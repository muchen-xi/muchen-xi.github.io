#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ECS 机房容灾执行器 —— 5 分钟全量 TCP 探测 + 切换 / 恢复（契约 v1）

与树莓派 dr_agent 同规则（monitoring/DR-OBSERVER-CONTRACT.md）：
  - 切换：连续 3 次完整探测不健康 + 权威状态 primary + 自身网络正常
  - 恢复：连续 3 次健康 + 权威状态 backup/mixed + peer(_dr-pi/_dr-gh) 非 unhealthy
          + _dr-snap.ts 满足 1800s 最小驻留 + 快照 IP 逐条健康校验
  - 状态迁移（primary↔backup/mixed/empty）时 fails/streak 归零
  - 快照写 _dr-snap（who=ecs），优先 last_good_ips，绝不把当前记录当恢复目标
  - 会签读写失败绝不阻断切换；写操作失败推「服务器故障」，切换/恢复推「主站宕机」

与 30 秒探活的分工：
  - site-watch.service 每 30s 只做用户侧可达性探活 + 快速告警；
  - 本服务每 5 分钟做权威记录 + 逐 IP TCP/TLS 全量探测，负责切换/恢复决策。

用法：
  python3 ecs_dr.py                 # 常驻，对齐 5 分钟整点
  python3 ecs_dr.py --once          # 跑一轮完整探测（默认 dry-run 只看不做）
  python3 ecs_dr.py --once --live   # 跑一轮并允许真实执行
  DR_ECS_DRY=1 环境变量强制 dry-run
"""

from __future__ import annotations

import json
import os
import socket
import ssl
import sys
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

sys.path.insert(0, "/opt/ipopt")

DOMAIN = "chenxiuniverse.top"
ENV_FILE = "/opt/ipopt/env"
STATE_DIR = "/opt/dr"
STATE = STATE_DIR + "/state.json"
HOLD = STATE_DIR + "/manual_hold.json"
LOG = "/var/log/ecs-dr.log"
PUSH_ENV = "/etc/morning-push.env"

VERCEL_IPS = ["76.76.21.21"]
GH_PAGES_IPS = ["185.199.108.153", "185.199.109.153", "185.199.110.153", "185.199.111.153"]
BACKUP_SET = set(VERCEL_IPS) | set(GH_PAGES_IPS)
PAGES_HOST = "starkeeper-bpw.pages.dev"

HOST_WWW = "www." + DOMAIN
HOST_STAR = "starkeeper." + DOMAIN

FULL_INTERVAL = 300
FAILS_TO_SWITCH = 3
STREAK_TO_RESTORE = 3
MIN_DWELL = 1800
PEER_MAX_AGE = 1200
SWITCH_DEBOUNCE = 300
PROBE_TIMEOUT = 5
UA = "chenxiuniverse-monitor/1.0"

CTX = ssl.create_default_context()


# ───────────────────────── 基础 ─────────────────────────

def load_env(path):
    try:
        with open(path, encoding="utf-8-sig") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, _, v = line.partition("=")
                os.environ.setdefault(k.strip(), v.strip().strip("\"'"))
    except OSError:
        pass


def log(msg):
    line = time.strftime("%Y-%m-%d %H:%M:%S") + " " + msg
    print(line)
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")
        if os.path.getsize(LOG) > 2_000_000:
            with open(LOG, encoding="utf-8") as f:
                tail = f.readlines()[-4000:]
            with open(LOG, "w", encoding="utf-8") as f:
                f.writelines(tail)
    except OSError:
        pass


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_ts(value):
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc).timestamp()
    except (ValueError, TypeError):
        return None


def load_state():
    try:
        with open(STATE, encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(st):
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        tmp = STATE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(st, f, ensure_ascii=False, sort_keys=True)
        os.replace(tmp, STATE)
    except OSError as e:
        log("STATE-WRITE-FAIL %s" % e)


def manual_hold_active(now=None):
    """Manual hold gate written by ops-console v2 (single-source-of-truth).

    Fail closed: an unreadable/partial hold file counts as held, so the auto
    executor never writes DNS while the console may be switching.
    """
    if not os.path.exists(HOLD):
        return False, ""
    try:
        with open(HOLD, encoding="utf-8") as f:
            rec = json.load(f)
        if not isinstance(rec, dict) or not rec.get("active"):
            return False, ""
        until_raw = str(rec.get("until") or "")
        if not until_raw:
            return True, "hold file has no until; fail-closed"
        until = datetime.fromisoformat(until_raw.replace("Z", "+00:00"))
        if until.tzinfo is None:
            until = until.replace(tzinfo=timezone.utc)
        now = now or datetime.now(timezone.utc)
        if until <= now:
            return False, ""
        return True, str(rec.get("reason") or rec.get("operationId") or "manual hold")
    except Exception as e:  # malformed JSON, permissions, bad timestamp
        return True, "hold file unreadable: %s" % e


def notify_dedup(st, sig, title, body, cooldown=1800):
    """同类告警去重：同一签名在 cooldown 内只发一次。

    2026-11-17 事故中 RESTORE-FAIL 每 5 分钟重发、连续 2.5 小时；状态没有变化时
    重复告警只会淹没真正的信息。签名由调用方用「动作 + 错误摘要」构造。
    """
    now = time.time()
    prev = st.get("last_alert") or {}
    if prev.get("sig") == sig and now - float(prev.get("epoch") or 0) < cooldown:
        log("NOTIFY-SKIP 重复告警 %s（%ds 内已发过）" % (sig, cooldown))
        return False
    st["last_alert"] = {"sig": sig, "epoch": now}
    return notify(title, body)


def push_config():
    """从 morning-push.env 读 (sendkey, url_template)。

    2026-11-28 修复：此前 notify 硬编码 sctapi.ftqq.com，env 里的 PUSH_URL 从未生效；
    换通知渠道时只能改代码。现在优先用 PUSH_URL（{sendkey} 占位）。
    """
    key, url = None, "https://sctapi.ftqq.com/{sendkey}.send"
    try:
        with open(PUSH_ENV, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line.startswith("#") or "=" not in line:
                    continue
                k, _, v = line.partition("=")
                v = v.strip().strip("\"'")
                if k.strip() == "SENDKEY" and v:
                    key = v
                elif k.strip() == "PUSH_URL" and v:
                    url = v
    except OSError:
        pass
    return key, url


def sendkey():
    return push_config()[0]


ALERT_LOG = "/var/log/ecs-dr-alerts.log"


def alert_fallback(title, body, reason):
    """推送失败时落本地告警日志，保证「告警不丢」可被巡检/grep 发现。"""
    try:
        with open(ALERT_LOG, "a", encoding="utf-8") as f:
            f.write("%s | %s | %s | %s\n" % (utc_now(), title, reason,
                                             body.replace("\n", " ")[:500]))
    except OSError:
        pass


def notify(title, body):
    key, url_template = push_config()
    if not key:
        log("NOTIFY-FAIL no SENDKEY")
        alert_fallback(title, body, "no SENDKEY")
        return False
    try:
        data = urllib.parse.urlencode({"title": title, "desp": body}).encode()
        api = url_template.replace("{sendkey}", key).replace("%s", key, 1)
        req = urllib.request.Request(
            api, data=data, headers={"User-Agent": "ecs-dr/1.0"})
        with urllib.request.urlopen(req, timeout=10) as r:
            raw = r.read().decode("utf-8", "replace")
            code = None
            try:
                payload = json.loads(raw)
                if isinstance(payload, dict):
                    code = payload.get("code")
            except ValueError:
                payload = None
            ok = r.status == 200 and (code is None or str(code) == "0")
            if ok:
                log("NOTIFY %d [主站宕机] %s" % (r.status, title))
                return True
            log("NOTIFY-FAIL HTTP %s code=%s body=%s" % (r.status, code, raw[:160]))
            alert_fallback(title, body, "HTTP %s code=%s" % (r.status, code))
            return False
    except Exception as e:
        log("NOTIFY-FAIL %s" % e)
        alert_fallback(title, body, str(e))
        return False


# ───────────────────────── 阿里云 DNS ─────────────────────────

import alidns_rpc as ali  # noqa: E402


def unescape_txt(value):
    if value is None:
        return None
    value = value.strip()
    if value.startswith('"') and value.endswith('"'):
        value = value[1:-1]
    return value.replace('\\"', '"').replace("\\\\", "\\")


def read_board(name):
    try:
        raw = unescape_txt(ali.get_txt(name + "." + DOMAIN, DOMAIN))
    except Exception as e:
        log("BOARD-READ-FAIL %s: %s" % (name, e))
        return {}
    if not raw:
        return {}
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except ValueError:
        return {}


def write_board(name, payload):
    """写会签 TXT（best-effort，≤255 字节，失败只记日志）。"""
    text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    if len(text.encode("utf-8")) > 255:
        for keep in (2, 1):
            p = dict(payload)
            for key in ("www", "www_oversea"):
                if isinstance(p.get(key), list):
                    p[key] = p[key][:keep]
            text = json.dumps(p, ensure_ascii=False, separators=(",", ":"))
            if len(text.encode("utf-8")) <= 255:
                break
    try:
        ali.set_txt(name + "." + DOMAIN, text, DOMAIN)
    except Exception as e:
        log("BOARD-WRITE-FAIL %s: %s" % (name, e))


def records_for(rr, line=None, rtype=None):
    recs = ali.describe_records(DOMAIN, rr, rtype or "")
    out = [r for r in recs if r.get("RR") == rr]
    if line is not None:
        out = [r for r in out if (r.get("Line") or "default") == line]
    return out


def ips_of(rr, line, rtype="A"):
    return [str(r.get("Value")) for r in records_for(rr, line, rtype)]


def set_a(rr, line, ips):
    return ali.set_a_records(rr, line, list(ips), DOMAIN)


def _is_conflict_error(exc):
    msg = str(exc)
    return any(k in msg for k in ("DomainRecordDuplicate", "DomainRecordConflict",
                                  "RecordAlreadyExists", "Forbidden.RecordExist"))


def set_cname(rr, line, target):
    """把 rr+line 收敛为单个 CNAME target。

    2026-11-28 修复：旧实现先把同线路 A/CNAME 全删掉再 Add，Add 被限流/网络失败时
    该线路留下 0 条记录（NXDOMAIN，需人工介入）。新顺序：先建后删；冲突类错误才
    允许短暂退化，且失败必须回滚原记录。
    """
    recs = records_for(rr, line)
    others = [r for r in recs if not (str(r.get("Type", "")).upper() == "CNAME"
                                      and r.get("Value") == target)]
    has_target = len(others) != len(recs)
    if has_target:
        # 目标 CNAME 已在位：只清理多余记录
        for r in others:
            try:
                ali.call("DeleteDomainRecord", {"RecordId": r["RecordId"]})
            except Exception as e:
                log("CNAME-CLEANUP-FAIL %s: %s" % (r.get("RecordId"), e))
        return bool(others)

    try:
        ali.call("AddDomainRecord", {"DomainName": DOMAIN, "RR": rr, "Type": "CNAME",
                                     "Value": target, "Line": line, "TTL": 600})
    except Exception as e:
        if not _is_conflict_error(e):
            raise                      # 非冲突：一条记录都没动
        # 冲突（同线路已有 A/CNAME）：记录旧值 → 删除 → 再建，失败则回滚
        backup = [(str(r.get("Type", "")).upper(), str(r.get("Value")))
                  for r in recs]
        for r in recs:
            ali.call("DeleteDomainRecord", {"RecordId": r["RecordId"]})
        try:
            ali.call("AddDomainRecord", {"DomainName": DOMAIN, "RR": rr, "Type": "CNAME",
                                         "Value": target, "Line": line, "TTL": 600})
        except Exception as e2:
            log("CNAME-SWITCH-FAIL 建 CNAME 失败（%s），回滚原记录" % e2)
            for rtype, value in backup:
                try:
                    ali.call("AddDomainRecord", {"DomainName": DOMAIN, "RR": rr,
                                                 "Type": rtype or "A", "Value": value,
                                                 "Line": line, "TTL": 600})
                except Exception as e3:
                    log("CNAME-ROLLBACK-FAIL %s(%s): %s" % (rtype, value, e3))
            raise

    for r in others:
        try:
            ali.call("DeleteDomainRecord", {"RecordId": r["RecordId"]})
        except Exception as e:
            log("CNAME-CLEANUP-FAIL %s: %s" % (r.get("RecordId"), e))
    return True


def set_a_from_cname(rr, line, ips):
    """恢复：删掉该线路的 CNAME，再把 A 记录收敛为 ips。

    阿里云不允许同线路 CNAME 与 A 并存，因此必须先删 CNAME 再写 A；写 A 失败时
    回滚 CNAME，保证结束状态绝不为零记录。
    """
    c_recs = records_for(rr, line, "CNAME")
    if not c_recs:
        return set_a(rr, line, ips)
    c_values = [str(r.get("Value")) for r in c_recs]
    for r in c_recs:
        ali.call("DeleteDomainRecord", {"RecordId": r["RecordId"]})
    try:
        changed = set_a(rr, line, ips)
    except Exception:
        for value in c_values:
            try:
                ali.call("AddDomainRecord", {"DomainName": DOMAIN, "RR": rr, "Type": "CNAME",
                                             "Value": value, "Line": line, "TTL": 600})
            except Exception as e:
                log("SET-A-ROLLBACK-CNAME-FAIL %s: %s" % (value, e))
        raise
    return True if changed or c_values else False


# ───────────────────────── 状态推导 ─────────────────────────

def mode_www():
    d = ips_of("www", "default")
    o = ips_of("www", "oversea")
    if not d and not o:
        return "empty", d, o
    if not d or not o:
        return "mixed", d, o
    if all(ip in BACKUP_SET for ip in d) and all(ip in BACKUP_SET for ip in o):
        return "backup", d, o
    if not any(ip in BACKUP_SET for ip in d + o):
        return "primary", d, o
    return "mixed", d, o


def mode_starkeeper():
    recs = records_for("starkeeper", "default")
    a = [str(r.get("Value")) for r in recs if str(r.get("Type", "")).upper() == "A"]
    c = [str(r.get("Value")) for r in recs if str(r.get("Type", "")).upper() == "CNAME"]
    if not a and not c:
        return "empty", a
    if c and not a:
        return "backup", a
    if a and not c:
        if all(ip in BACKUP_SET for ip in a):
            return "backup", a
        if any(ip in BACKUP_SET for ip in a):
            return "mixed", a
        return "primary", a
    return "mixed", a


def aggregate(m1, m2):
    if m1 == m2 and m1 in ("primary", "backup"):
        return m1
    if m1 == "empty" and m2 == "empty":
        return "empty"
    return "mixed"


# ───────────────────────── 探测 ─────────────────────────

def probe_ip(ip, host):
    """TCP+TLS+HTTP 直连探测；返回 (ip, code, ms)。code='000' 表示不可达。"""
    t0 = time.monotonic()
    sock = None
    try:
        sock = socket.create_connection((ip, 443), timeout=PROBE_TIMEOUT)
        ssock = CTX.wrap_socket(sock, server_hostname=host)
        req = ("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n"
               "Accept: */*\r\nConnection: close\r\n\r\n" % (host, UA)).encode()
        ssock.sendall(req)
        data = ssock.recv(128)
        ssock.close()
        parts = data.split(b" ")
        code = parts[1].decode("ascii", "replace") if len(parts) > 1 else "000"
        return ip, code, int((time.monotonic() - t0) * 1000)
    except Exception:
        try:
            if sock:
                sock.close()
        except OSError:
            pass
        return ip, "000", int((time.monotonic() - t0) * 1000)


def probe_line(ips, host):
    """并行探测一条线路的多个 IP；healthy=任一 <500。"""
    if not ips:
        return {"healthy": False, "codes": {}, "best_ms": None, "present": False}
    codes = {}
    best = None
    with ThreadPoolExecutor(max_workers=min(8, len(ips))) as ex:
        for ip, code, ms in ex.map(lambda x: probe_ip(x, host), ips):
            codes[ip] = code
            if code.isdigit() and int(code) < 500 and (best is None or ms < best):
                best = ms
    healthy = any(c.isdigit() and int(c) < 500 for c in codes.values())
    return {"healthy": healthy, "codes": codes, "best_ms": best, "present": True}


def self_net_ok():
    try:
        s = socket.create_connection(("223.5.5.5", 53), timeout=4)
        s.close()
        return True
    except OSError:
        return False


# ───────────────────────── 快照 / peer ─────────────────────────

def valid_ips(value):
    return isinstance(value, list) and bool(value) and all(
        isinstance(x, str) and x for x in value)


def snapshot_arrays(st):
    out = {}
    lg = st.get("last_good_ips") or {}
    for key in ("www", "www_oversea", "starkeeper"):
        ips = lg.get(key)
        if valid_ips(ips) and not any(ip in BACKUP_SET for ip in ips):
            out[key] = list(ips)
    return out


def write_snap(direction, arrays):
    """写 _dr-snap：优先 last_good_ips（arrays），缺失才沿用既有有效数组（契约 2.2）。"""
    existing = read_board("_dr-snap")
    snap = {"v": 1, "ts": utc_now(), "who": "ecs", "dir": direction}
    for key in ("www", "www_oversea", "starkeeper"):
        if valid_ips(arrays.get(key)):
            snap[key] = list(arrays[key])
        elif valid_ips(existing.get(key)):
            snap[key] = list(existing[key])
    text = json.dumps(snap, ensure_ascii=False, separators=(",", ":"))
    if len(text.encode("utf-8")) > 255:
        # 2026-11-28 修复：三键一起截（各 2 → 各 1），仍超长才最后丢 starkeeper。
        # 旧顺序先 pop starkeeper，在 5 IP/线时必然丢掉 starkeeper 恢复目标
        # （2026-11-17 事故：切换后 starkeeper 永远无法自动恢复）。
        fitted = None
        for keep in (2, 1):
            p = dict(snap)
            for key in ("www", "www_oversea", "starkeeper"):
                if isinstance(p.get(key), list):
                    p[key] = p[key][:keep]
            t = json.dumps(p, ensure_ascii=False, separators=(",", ":"))
            if len(t.encode("utf-8")) <= 255:
                fitted = (p, t)
                break
        if fitted is None:                 # 兜底：仍超长才牺牲 starkeeper
            p = dict(snap)
            p.pop("starkeeper", None)
            for key in ("www", "www_oversea"):
                if isinstance(p.get(key), list):
                    p[key] = p[key][:1]
            fitted = (p, json.dumps(p, ensure_ascii=False, separators=(",", ":")))
        snap, text = fitted
    try:
        ali.set_txt("_dr-snap." + DOMAIN, text, DOMAIN)
        log("SNAP 已写入（dir=%s, who=ecs）" % direction)
        return True
    except Exception as e:
        log("SNAP-WRITE-FAIL %s（不阻断切换）" % e)
        return False


def peer_verdict(name):
    data = read_board(name)
    if not data:
        return "absent"
    ts = parse_ts(data.get("ts"))
    if ts is None:
        return "unknown"
    if time.time() - ts > PEER_MAX_AGE:
        return "stale"
    verdict = data.get("verdict")
    if verdict in ("healthy", "unhealthy"):
        return verdict
    return "unknown"


# ───────────────────────── 完整探测 ─────────────────────────

def full_probe(st, live=True):
    try:
        mw, www_d, www_o = mode_www()
        ms_, star_ips = mode_starkeeper()
    except Exception as e:
        st["last_api_error"] = "%s: %s" % (type(e).__name__, e)
        log("API-FAIL 权威记录读取失败（冻结计数）: %s" % e)
        return None

    mode = aggregate(mw, ms_)
    if st.get("mode") != mode:
        log("MODE %s → %s（fails/streak 归零）" % (st.get("mode", "?"), mode))
        st["fails"] = 0
        st["streak"] = 0
        st["mode"] = mode

    # 探测目标：primary 看权威记录；backup/mixed 看快照里的主站 IP
    if mode == "primary":
        lines = {
            "www.default": (www_d, HOST_WWW),
            "www.oversea": (www_o, HOST_WWW),
            "starkeeper": (star_ips, HOST_STAR),
        }
    else:
        snap = read_board("_dr-snap")
        lines = {}
        for key, host in (("www", HOST_WWW), ("www_oversea", HOST_WWW),
                          ("starkeeper", HOST_STAR)):
            ips = snap.get(key) or []
            if valid_ips(ips):
                lines[key] = (list(ips), host)

    results = {}
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = {k: ex.submit(probe_line, ips, host) for k, (ips, host) in lines.items()}
        for k, f in futs.items():
            results[k] = f.result()

    net = "ok" if self_net_ok() else "broken"
    if not results:
        verdict = "unknown"
    elif any(not r["healthy"] for r in results.values()):
        verdict = "unhealthy"
    else:
        verdict = "healthy"

    # 记录最后一次健康的权威 IP（仅 primary 语义、且不含备站 IP）
    # 每线只留 2 个：快照 3 键 × 2 IP ≈ 200B，天然装进 255B，避免触发裁剪丢键。
    if mode == "primary" and verdict == "healthy":
        lg = st.setdefault("last_good_ips", {})
        if valid_ips(www_d) and not any(ip in BACKUP_SET for ip in www_d):
            lg["www"] = list(www_d)[:2]
        if valid_ips(www_o) and not any(ip in BACKUP_SET for ip in www_o):
            lg["www_oversea"] = list(www_o)[:2]
        if valid_ips(star_ips) and not any(ip in BACKUP_SET for ip in star_ips):
            lg["starkeeper"] = list(star_ips)[:2]

    # 快照无任何主站 IP：backup/mixed 下 lines 为空 → verdict 恒 unknown → 恢复永不触发。
    # 契约允许 bare 快照，但必须显式告警一次（此前完全静默，运维只看到一直停在备站）。
    if mode in ("backup", "mixed") and not lines:
        if not st.get("snap_missing_alerted"):
            st["snap_missing_alerted"] = True
            notify("服务器故障: 容灾快照缺失，自动恢复不可用",
                   "mode=%s 且 _dr-snap 无任何主站 IP 数组。\n"
                   "恢复判定无法运行，需人工补快照或手动改回 DNS。" % mode)
        log("SNAP-MISSING mode=%s（lines 为空，恢复判定不可用）" % mode)
    elif st.get("snap_missing_alerted"):
        st.pop("snap_missing_alerted", None)

    if verdict == "unhealthy":
        st["fails"] = int(st.get("fails", 0)) + 1
        st["streak"] = 0
    elif verdict == "healthy":
        st["streak"] = int(st.get("streak", 0)) + 1
        st["fails"] = 0
    # unknown：冻结计数

    st["last_verdict"] = verdict
    st["last_net"] = net
    st["last_lines"] = {k: (";".join("%s=%s" % (ip, code) for ip, code in v["codes"].items())
                            if v["codes"] else "none")
                        for k, v in results.items()}
    st["target_modes"] = {"www": mw, "starkeeper": ms_}
    st["seq"] = int(st.get("seq", 0)) + 1

    log("FULL mode=%s verdict=%s net=%s fails=%d streak=%d lines=%s" % (
        mode, verdict, net, int(st.get("fails", 0)), int(st.get("streak", 0)),
        ", ".join("%s:%s" % (k, v["codes"]) for k, v in results.items()) or "无"))

    if live:
        write_board("_dr-ecs", {
            "v": 1, "ts": utc_now(), "who": "ecs", "seq": st["seq"],
            "verdict": verdict, "net": net, "mode": mode,
            "fails": int(st.get("fails", 0)),
            "lines": {k: ("200" if results.get(k, {}).get("healthy") else "000")
                      for k in results},
        })
    else:
        log("DRY 不写会签板 _dr-ecs")
    return {"mode": mode, "verdict": verdict, "net": net,
            "target_modes": {"www": mw, "starkeeper": ms_},
            "lines": results, "snap": read_board("_dr-snap")}


# ───────────────────────── 切换 / 恢复 ─────────────────────────

def verify_ips(ips, host):
    ok = []
    with ThreadPoolExecutor(max_workers=min(8, max(1, len(ips)))) as ex:
        for ip, code, _ms in ex.map(lambda x: probe_ip(x, host), ips):
            if code.isdigit() and int(code) < 500:
                ok.append(ip)
    return ok


def maybe_switch(st, res, live):
    if res["mode"] != "primary":
        return False
    if int(st.get("fails", 0)) < FAILS_TO_SWITCH:
        return False
    if res["net"] != "ok":
        log("SWITCH-SKIP 自身网络异常")
        return False
    now = time.time()
    if now - float(st.get("last_switch_epoch", 0) or 0) < SWITCH_DEBOUNCE:
        log("SWITCH-SKIP 距上次切换不足 %ds" % SWITCH_DEBOUNCE)
        return False

    targets = [t for t, m in res["target_modes"].items() if m == "primary"]
    if not targets:
        log("SWITCH-SKIP 无 primary 目标")
        return False
    log("SWITCH 计划切换: %s（连续 %d 次不健康）" % (",".join(targets), st["fails"]))
    if not live:
        log("DRY 将切换 %s；快照数组=%s" % (targets, snapshot_arrays(st)))
        return False

    write_snap("backup", snapshot_arrays(st))
    changes, errors = [], []
    for t in targets:
        try:
            if t == "www":
                # rr × line 各自兜底：health 单条写失败不得中断 oversea/health 的后续切换
                # （树莓派实现同样要求 health 失败不污染 www 成败判定）。
                for rr in ("www", "health"):
                    for line in ("default", "oversea"):
                        try:
                            cur = ips_of(rr, line)
                            if rr == "health" and not cur:
                                changes.append("health(%s) 无记录，跳过" % line)
                                continue
                            if sorted(cur) == sorted(VERCEL_IPS):
                                changes.append("%s(%s) 已是备站" % (rr, line))
                                continue
                            if set_a(rr, line, VERCEL_IPS):
                                changes.append("%s(%s): %s → %s" % (
                                    rr, line, ",".join(sorted(cur)) or "无", ",".join(VERCEL_IPS)))
                        except Exception as e:
                            errors.append("%s(%s): %s" % (rr, line, e))
            else:
                cur = ips_of("starkeeper", "default")
                if set_cname("starkeeper", "default", PAGES_HOST):
                    changes.append("starkeeper(default): A %s → CNAME %s" % (
                        ",".join(sorted(cur)) or "无", PAGES_HOST))
                else:
                    changes.append("starkeeper(default) 已是备站")
        except Exception as e:
            errors.append("%s: %s" % (t, e))

    st["last_switch_epoch"] = now
    st["last_switch_dir"] = "backup"
    if errors:
        log("SWITCH-FAIL %s" % "; ".join(errors))
        notify_dedup(st, "switch:" + "|".join(sorted(errors)),
                     "服务器故障: 容灾切换失败（可能半切）",
                     "目标: %s\n错误:\n  - %s\n已完成:\n  - %s\n请人工核对解析。"
                     % (",".join(targets), "\n  - ".join(errors), "\n  - ".join(changes) or "无"))
        return False

    st.pop("last_alert", None)
    st["fails"] = 0
    st["streak"] = 0
    log("SWITCH-OK %s" % "; ".join(changes))
    notify("主站宕机: 已切换到备站",
           "ECS 机房节点执行切换（连续 %d 次完整探测不健康）。\n"
           "改动: %s\n快照: _dr-snap（dir=backup, who=ecs）\n"
           "恢复条件: 主站路径连续 3 次健康 + 驻留 ≥30 分钟。"
           % (FAILS_TO_SWITCH, "; ".join(changes)))
    return True


def maybe_restore(st, res, live):
    if res["mode"] not in ("backup", "mixed"):
        return False
    if int(st.get("streak", 0)) < STREAK_TO_RESTORE:
        return False
    if res["net"] != "ok":
        log("RESTORE-SKIP 自身网络异常")
        return False
    for peer in ("_dr-pi", "_dr-gh"):
        v = peer_verdict(peer)
        if v == "unhealthy":
            log("RESTORE-SKIP peer(%s)=unhealthy" % peer)
            return False

    snap = res.get("snap") or {}
    ts = parse_ts(snap.get("ts"))
    dwell = (time.time() - ts) if ts else None
    if dwell is not None and dwell < MIN_DWELL:
        log("RESTORE-SKIP 最小驻留未到（%.0fs < %ds）" % (dwell, MIN_DWELL))
        return False
    if not valid_ips(snap.get("www")):
        log("RESTORE-SKIP 快照无有效 www IP，拒绝猜测")
        return False

    targets = [t for t, m in res["target_modes"].items() if m in ("backup", "mixed")]
    if not targets:
        # 例：www=primary + starkeeper=empty → aggregate=mixed，但没有可恢复目标。
        # 旧实现会走完空循环，写快照并推「已恢复主站（无变更）」，掩盖真实状态。
        log("RESTORE-SKIP 无可恢复目标（www=%s starkeeper=%s, aggregate=%s）" % (
            res["target_modes"].get("www"), res["target_modes"].get("starkeeper"),
            res["mode"]))
        return False
    log("RESTORE 计划恢复: %s（连续 %d 次健康，驻留=%s）" % (
        ",".join(targets), st["streak"], ("%.0fs" % dwell) if dwell else "无"))
    if not live:
        log("DRY 将恢复 %s；快照=%s" % (targets, snap))
        return False

    changes, errors = [], []
    for t in targets:
        try:
            if t == "www":
                for line, key in (("default", "www"), ("oversea", "www_oversea")):
                    try:
                        ips = [str(x) for x in (snap.get(key) or [])]
                        if not ips:
                            errors.append("%s(%s) 快照无 IP（切换时未采集到恢复目标）" % (key, line))
                            continue
                        ok = verify_ips(ips, HOST_WWW)
                        if not ok:
                            errors.append("%s(%s) 快照 IP 全部不可达: %s" % (
                                key, line, ",".join(ips)))
                            continue
                        for rr in ("www", "health"):
                            if rr == "health" and not ips_of("health", line):
                                continue
                            if set_a(rr, line, ok):
                                changes.append("%s(%s) → %s" % (rr, line, ",".join(ok)))
                    except Exception as e:
                        errors.append("%s(%s): %s" % (key, line, e))
            else:
                ips = [str(x) for x in (snap.get("starkeeper") or [])]
                if not ips:
                    errors.append("starkeeper 快照无 IP（切换时未采集到恢复目标）")
                    continue
                ok = verify_ips(ips, HOST_STAR)
                if not ok:
                    errors.append("starkeeper 快照 IP 全部不可达: %s" % ",".join(ips))
                    continue
                if set_a_from_cname("starkeeper", "default", ok):
                    changes.append("starkeeper(default) → A %s" % ",".join(ok))
        except Exception as e:
            errors.append("%s: %s" % (t, e))

    if errors and not changes:
        log("RESTORE-FAIL %s" % "; ".join(errors))
        notify_dedup(st, "restore:" + "|".join(sorted(errors)),
                     "服务器故障: 容灾恢复失败",
                     "目标: %s\n错误:\n  - %s" % (",".join(targets), "\n  - ".join(errors)))
        return False
    if errors:
        log("RESTORE-PARTIAL %s" % "; ".join(errors))
    if not changes:
        log("RESTORE-NOOP 本轮无实际改动")
        return False

    st.pop("last_alert", None)
    write_snap("restore", {})
    st["streak"] = 0
    st["fails"] = 0
    st["last_switch_epoch"] = time.time()
    st["last_switch_dir"] = "restore"
    log("RESTORE-OK %s" % "; ".join(changes))
    notify("主站宕机: 已恢复主站",
           "ECS 机房节点执行恢复（连续 %d 次健康，驻留 ≥30 分钟）。\n改动: %s\n"
           % (STREAK_TO_RESTORE, "; ".join(changes) or "无变更"))
    return True


# ───────────────────────── 主流程 ─────────────────────────

def one_round(st, live):
    res = full_probe(st, live)
    if res is None:
        # 契约 §五.5：查询失败 ≠ 无记录；冻结计数，但必须按连续轮次告警
        # （AK 过期/签名错是确定性 4xx，静默跑空会让容灾彻底失明且无人知晓）。
        st["api_error_streak"] = int(st.get("api_error_streak", 0)) + 1
        n = st["api_error_streak"]
        msg = st.get("last_api_error", "")
        fatal = "HTTP 4" in msg
        if fatal or n == 2:
            notify("服务器故障: 容灾 API 异常，判定已冻结",
                   "权威记录查询连续 %d 轮失败，已停止切换/恢复判定。\n最近错误: %s"
                   % (n, msg))
        elif n % 12 == 0:   # 约每小时提醒一次，避免每 5 分钟刷屏
            notify("服务器故障: 容灾 API 仍失败（已 %d 轮）" % n, msg)
        save_state(st)
        return False
    st.pop("api_error_streak", None)
    switched = maybe_switch(st, res, live)
    restored = maybe_restore(st, res, live)
    save_state(st)
    return switched or restored


def main():
    load_env(ENV_FILE)
    args = sys.argv[1:]
    once = "--once" in args
    live = ("--live" in args) if once else True
    if os.environ.get("DR_ECS_DRY") == "1":
        live = False
    st = load_state()
    os.makedirs(STATE_DIR, exist_ok=True)

    if once:
        log("START ecs-dr --once live=%s mode=%s" % (live, st.get("mode", "?")))
        held, hold_reason = manual_hold_active()
        if held:
            log("manual hold active; auto executor yields: %s" % hold_reason)
            return
        one_round(st, live)
        return

    log("START ecs-dr daemon interval=%ds live=%s" % (FULL_INTERVAL, live))
    while True:
        try:
            held, hold_reason = manual_hold_active()
            if held:
                log("manual hold active; auto executor yields: %s" % hold_reason)
            else:
                one_round(st, live)
        except Exception as e:
            log("ROUND-ERROR %s: %s" % (type(e).__name__, e))
        # 对齐到下一个 5 分钟整点
        now = time.time()
        nxt = (int(now // FULL_INTERVAL) + 1) * FULL_INTERVAL
        time.sleep(max(5, nxt - now))


if __name__ == "__main__":
    main()

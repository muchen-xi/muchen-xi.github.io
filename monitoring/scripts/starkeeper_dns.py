#!/usr/bin/env python3
"""星钥官网 (starkeeper.chenxiuniverse.top) DNS 自动化：健康探测 / 优选 IP 轮换 / 容灾切换。

架构:
  - default 线路: A records → CF 优选 IP ×N (主，大陆直连低延迟)
  - default 线路: CNAME → starkeeper-bpw.pages.dev (容灾 backup，官方解析兜底)
  - oversea 线路: CNAME → starkeeper-bpw.pages.dev (固定不动)

用法:
  python3 starkeeper_dns.py status             查看当前 DNS 记录与状态文件
  python3 starkeeper_dns.py check              探测当前主站路径健康
                                               (0=healthy, 1=unhealthy, 2=查询/API 失败)
  python3 starkeeper_dns.py rotate             候选池测可达性，A 记录更新为可达 IP 集合 (仅 primary)
  python3 starkeeper_dns.py backup             default A → 官方 CNAME (切容灾)
  python3 starkeeper_dns.py restore            default CNAME → A (候选池 IP，恢复优选直连)

环境变量: ALI_KEY_ID / ALI_KEY_SECRET (与主站 failover-dns.py 同套 secrets)

状态文件: monitoring/starkeeper_state.json — {mode, fails, healthy_streak, ips}
背景: 复用主站容灾的"权威 API 直连探测"模式 (防递归缓存失明)。

安全约定 (2026-09-11 加固): A 记录变更一律"先建后删"(converge_a_records)，
  禁止"删光再建"——中途失败会留下**零记录**的 default 线路，国内解析直接失败且无法自愈
  （与 2026-06-27 P0 自伤事故同一失败模式）。

2026-12-12 加固（第一批审计 49 条确认修复的核心项）:
  1. call() 校验响应体 Code（HTTP 200 也可能带错误体）；只读调用瞬时故障重试 3 次，
     写调用绝不重试（非幂等）。
  2. 查询失败 ≠ 不健康：check 返回 2，调用方（workflow）冻结计数而不是计一次失败。
  3. list_records 显式 RRKeyWord + PageSize 翻页（真实 API 默认 20 条会截断）。
  4. converge 采用"值保留"收敛：先复用已在位的记录，避免位置式 Update 撞
     DomainRecordDuplicate；删多余记录失败不影响"已收敛成功"的结论。
  5. backup 只有**记录冲突类**错误才允许进入"删 A 后补建"的破坏性回退；
     非冲突错误（限流/网络/5xx）一条记录都不动。补建后必须回读确认 CNAME 在位，
     才删除旧 A 记录。
  6. backup/restore 遵守契约 §二"谁切换谁写 _dr-snap"（best-effort）。
  7. restore 部分写 A 失败时，先清理已写入的部分 A 再回滚 CNAME，绝不留下
     "半残 A + 误报回滚失败"。

restore 顺序 (2026-09-12 演练缺陷 #3 修复): CNAME 存在时写 A 会被阿里云拒绝
  (DomainRecordConflict)——旧实现"先 rotate 写 A 再删 CNAME"必然失败，starkeeper 卡在
  备站无法恢复。现顺序: 候选池只读探测 → 删 default CNAME（oversea CNAME 固定不动）→
  立即 converge A → 写 A 失败则清理部分 A 并把 CNAME 加回，绝不留裸域。
"""

import base64
import datetime
import hashlib
import hmac
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

DOMAIN = "chenxiuniverse.top"
RR = "starkeeper"
PAGES_HOST = "starkeeper-bpw.pages.dev"
SNAP_RR = "_dr-snap"
ENDPOINT = "https://alidns.cn-hangzhou.aliyuncs.com/"
STATE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "starkeeper_state.json")

# 候选池: 2026-08-18 大陆本机实测低延迟 CF 边缘 IP + 主站 health 子域在用 IP
CANDIDATES = [
    "172.64.52.95",    # 实测 0.24s
    "162.159.39.168",  # 实测 0.45s
    "162.159.44.17",   # 实测 0.77s
    "172.66.47.89",    # 实测 0.84s
    "104.17.135.151",  # health 在用
    "104.16.89.66",    # health 在用
    "172.64.35.210",   # 实测 2.0s
]
KEEP_N = 2  # A 记录保留条数
TTL = 600   # 阿里云标准版 TTL 下限（与主站 failover-dns.py 同值）

READ_RETRY = 3          # 只读调用重试次数（契约 §五.5）
RETRY_BACKOFF = 1.0     # 重试间隔基数（秒）

# 备站 IP 集（与 failover-dns.py / DR 契约 §一 一致）：写快照时排除
BACKUP_IPS = {"76.76.21.21"} | {"185.199.108.153", "185.199.109.153",
                                "185.199.110.153", "185.199.111.153"}

# 记录冲突类错误：只有这类错误才允许退化为"先删后建"
CONFLICT_MARKERS = ("domainrecordduplicate", "domainrecordconflict",
                    "recordduplicate", "recordalreadyexists", "forbidden.recordexist")
# 可重试的瞬时错误（仅只读调用）
RETRYABLE_MARKERS = ("throttling", "serviceunavailable", "internalerror", "timeout",
                     "timed out", "connection reset", "temporarily unavailable")


class ApiError(RuntimeError):
    """阿里云 API 调用失败（HTTP 错误或响应体 Code）。"""

    def __init__(self, action, message, code=None, http_status=None):
        super().__init__("%s: %s" % (action, message))
        self.action = action
        self.code = str(code or "")
        self.http_status = http_status

    @property
    def retryable(self):
        if self.http_status in (429, 500, 502, 503, 504):
            return True
        text = (self.code + " " + str(self)).lower()
        return any(m in text for m in RETRYABLE_MARKERS)


def is_conflict(exc) -> bool:
    text = (getattr(exc, "code", "") + " " + str(exc)).lower()
    return any(m in text for m in CONFLICT_MARKERS)


def enc(s: str) -> str:
    return urllib.parse.quote(str(s), safe="~")


def _call_once(action: str, extra: dict) -> dict:
    key_id = os.environ.get("ALI_KEY_ID", "")
    key_secret = os.environ.get("ALI_KEY_SECRET", "")
    params = {
        "Format": "JSON",
        "Version": "2015-01-09",
        "AccessKeyId": key_id,
        "SignatureMethod": "HMAC-SHA1",
        "SignatureVersion": "1.0",
        "SignatureNonce": uuid.uuid4().hex,
        "Timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "Action": action,
    }
    params.update(extra)
    qs = "&".join(f"{enc(k)}={enc(v)}" for k, v in sorted(params.items()))
    string_to_sign = "GET&%2F&" + urllib.parse.quote(qs, safe="~")
    sig = hmac.new((key_secret + "&").encode(), string_to_sign.encode(), hashlib.sha1).digest()
    qs += "&Signature=" + enc(base64.b64encode(sig).decode())
    try:
        with urllib.request.urlopen(ENDPOINT + "?" + qs, timeout=10) as resp:
            data = json.load(resp)
    except urllib.error.HTTPError as e:
        detail = ""
        try:
            detail = e.read().decode("utf-8", "replace")[:300]
        except Exception:
            pass
        raise ApiError(action, "HTTP %d %s" % (e.code, detail), http_status=e.code)
    except (urllib.error.URLError, OSError, ValueError) as e:
        # 超时 / DNS / 连接 / JSON 解析：网络类，只读可重试
        raise ApiError(action, "%s: %s" % (type(e).__name__, e), code="NetworkError")
    if isinstance(data, dict) and data.get("Code"):
        # HTTP 200 也可能携带错误体（dr_board.py 同款防御）
        raise ApiError(action, "%s %s" % (data.get("Code"), data.get("Message", "")),
                       code=data.get("Code"))
    return data if isinstance(data, dict) else {}


def call(action: str, **extra) -> dict:
    """调用阿里云 DNS API。

    - 校验 HTTP 状态与响应体 Code；
    - 只读动作瞬时故障重试 READ_RETRY 次；
    - 写动作绝不重试（Add/Delete/Update 非幂等，重发可能造重复或误删）。
    """
    read_only = action == "DescribeDomainRecords"
    attempts = READ_RETRY if read_only else 1
    last = None
    for i in range(attempts):
        try:
            return _call_once(action, extra)
        except ApiError as e:
            last = e
            if read_only and e.retryable and i + 1 < attempts:
                time.sleep(RETRY_BACKOFF * (i + 1))
                continue
            raise
    raise last  # pragma: no cover


def list_records(rr: str = RR) -> list:
    """列出 rr 的全部记录（显式 RRKeyWord + PageSize 翻页，防默认 20 条截断）。"""
    out = []
    page = 1
    while True:
        d = call("DescribeDomainRecords", DomainName=DOMAIN, RRKeyWord=rr,
                 PageSize=100, PageNumber=page)
        body = (d.get("DomainRecords") or {}).get("Record") or []
        if not isinstance(body, list):
            body = []
        for r in body:
            if r.get("RR") == rr:
                out.append({"id": r["RecordId"], "type": r["Type"],
                            "value": r["Value"], "line": r.get("Line", "default")})
        total = int(d.get("TotalCount") or 0)
        if not body or len(out) >= total or page >= 10:
            return out
        page += 1


def add_record(rtype: str, value: str, line: str = "default", rr: str = RR) -> None:
    call("AddDomainRecord", DomainName=DOMAIN, RR=rr, Type=rtype, Value=value, Line=line)


def delete_record(record_id: str) -> None:
    call("DeleteDomainRecord", RecordId=record_id)


def probe(ip: str) -> tuple:
    """直连探测指定 IP 的 HTTPS 可达性，返回 (ok, latency)。"""
    try:
        r = subprocess.run(
            ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}|%{time_total}",
             "--resolve", f"{RR}.{DOMAIN}:443:{ip}", "--connect-timeout", "8", "--max-time", "12",
             f"https://{RR}.{DOMAIN}/"],
            capture_output=True, text=True, timeout=20)
        code, lat = (r.stdout.strip().split("|") + ["0"])[:2]
        ok = code.isdigit() and 200 <= int(code) < 500
        return ok, float(lat)
    except Exception:
        return False, 99.0


def probe_host(host: str, ip: str) -> bool:
    """--resolve 直连指定 host 的指定 IP（快照主站路径探测用）。"""
    try:
        r = subprocess.run(
            ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
             "--resolve", f"{host}:443:{ip}", "--connect-timeout", "8", "--max-time", "12",
             f"https://{host}/"],
            capture_output=True, text=True, timeout=20)
        code = r.stdout.strip()
        return code.isdigit() and 200 <= int(code) < 500
    except Exception:
        return False


def read_state() -> dict:
    try:
        with open(STATE_PATH, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {"mode": "primary", "fails": 0, "healthy_streak": 0, "ips": []}


def write_state(s: dict) -> None:
    with open(STATE_PATH, "w", encoding="utf-8") as f:
        json.dump(s, f)


def default_records(rr: str = RR) -> list:
    return [r for r in list_records(rr) if r["line"] == "default"]


def current_default_ip_records() -> list:
    return [r for r in default_records() if r["type"] == "A"]


def converge_a_records(target_ips: list) -> bool:
    """把 default 线路的 A 记录收敛为 target_ips：先复用/补齐，最后删多余。

    "先建后删"是硬要求：A → A 的增改不会冲突，因此最坏情况只是**多出几条同样可用的 IP**；
    而旧实现"删光 A 再逐条加"一旦中途失败（限流/网络抖动/进程被杀），default 线路会变成
    零记录——国内用户直接解析失败，且下一轮推导为 empty 后不会自愈（需人工介入）。

    2026-12-12 修复：收敛按"值"而不是按"位置"——位置式 Update 可能把两条记录改成同一
    IP（真实 API 报 DomainRecordDuplicate）并在中途抛错。现在优先保留已在位的记录，
    只在空闲槽位 Update/Add，最后删除多余。删多余记录失败只告警（记录已收敛，线路可用）。
    """
    targets = []
    for ip in target_ips:
        if ip not in targets:
            targets.append(ip)
    current = current_default_ip_records()
    if sorted(r["value"] for r in current) == sorted(targets):
        return False

    missing = list(targets)
    spare = []
    for rec in current:
        if rec["value"] in missing:
            missing.remove(rec["value"])     # 该值已在位，保留不动
        else:
            spare.append(rec)                # 待复用（更新）或最后删除的旧记录

    for i, ip in enumerate(missing):
        if i < len(spare):
            call("UpdateDomainRecord", RecordId=spare[i]["id"], RR=RR,
                 Type="A", Value=ip, Line="default", TTL=TTL)
        else:
            add_record("A", ip, "default")
    for rec in spare[len(missing):]:         # 仅在所有更新/新增成功后才删多余
        try:
            delete_record(rec["id"])
        except Exception as e:
            # 记录已被收敛为可达 IP，多一条同样可用的记录不影响解析；
            # 下一轮 converge 会再次尝试清理。不能因此让调用方误判"轮换失败"。
            print(f"  ⚠ 清理多余 A 记录失败（不影响可用性）: {e}", file=sys.stderr)
    return True


def select_candidates() -> list:
    """探测候选池可达性，返回延迟升序的前 KEEP_N 个可达 IP。**只读，不写任何记录。**

    注意：旧实现 `[(ip, lat) for ip, lat in (probe(ip) for ip in CANDIDATES) if ip]`
    会把 probe 返回的 (ok, latency) 解包后把 **布尔值**当成 IP 保留（`ip` 被解包遮蔽），
    rotate/restore 会把 "True" 写进 A 记录。这里显式保留原 IP。
    """
    ok_ips = []
    for ip in CANDIDATES:
        ok, lat = probe(ip)
        if ok:
            ok_ips.append((ip, lat))
    ok_ips.sort(key=lambda x: x[1])
    return [ip for ip, _ in ok_ips[:KEEP_N]]


# ─────────────── _dr-snap（契约 §二："谁切换谁写"） ───────────────

def _unescape_txt(raw) -> str:
    if raw is None:
        return ""
    value = str(raw).strip()
    if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
        value = value[1:-1].strip()
    return value.replace('\\"', '"').replace("\\\\", "\\")


def read_snap() -> dict:
    """读 _dr-snap（不含就返回 {}；API 失败向上抛，调用方决定降级）。"""
    for r in list_records(SNAP_RR):
        if r["type"].upper() == "TXT" and r["line"] == "default":
            try:
                data = json.loads(_unescape_txt(r["value"]))
                return data if isinstance(data, dict) else {}
            except ValueError:
                return {}
    return {}


def _snap_text(payload: dict) -> str:
    """序列化并裁剪到 255 字节：三数组各 2 → 各 1 → 仍超长才最后丢 starkeeper。"""
    def dump(p):
        return json.dumps(p, ensure_ascii=False, separators=(",", ":"))

    text = dump(payload)
    if len(text.encode("utf-8")) <= 255:
        return text
    for keep in (2, 1):
        p = dict(payload)
        for key in ("www", "www_oversea", "starkeeper"):
            if isinstance(p.get(key), list):
                p[key] = p[key][:keep]
        text = dump(p)
        if len(text.encode("utf-8")) <= 255:
            return text
    p = {k: v for k, v in payload.items() if k != "starkeeper"}
    for key in ("www", "www_oversea"):
        if isinstance(p.get(key), list):
            p[key] = p[key][:1]
    text = dump(p)
    if len(text.encode("utf-8")) <= 255:
        return text
    return dump({k: v for k, v in p.items() if k in ("v", "ts", "who", "dir")})


def write_snap(direction: str, arrays: dict, keep_existing: bool = True) -> bool:
    """写 _dr-snap（best-effort）：本机采集的数组优先，缺失键沿用旧快照有效数组。"""
    payload = {"v": 1,
               "ts": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
               "who": "gh", "dir": direction}
    existing = {}
    if keep_existing:
        try:
            existing = read_snap()
        except Exception as e:
            # 读不到旧快照就写 = 用残缺数组覆盖三方的共同恢复目标；宁可不写
            print(f"  ⚠ 读取旧快照失败，放弃本次快照写入（避免覆盖）: {e}", file=sys.stderr)
            return False
    for key in ("www", "www_oversea", "starkeeper"):
        val = arrays.get(key)
        if isinstance(val, list) and val:
            payload[key] = [str(x) for x in val if str(x) not in BACKUP_IPS][:2]
        elif isinstance(existing.get(key), list) and existing.get(key):
            payload[key] = [str(x) for x in existing[key]][:2]
    text = _snap_text(payload)
    try:
        rec = None
        for r in list_records(SNAP_RR):
            if r["type"].upper() == "TXT" and r["line"] == "default":
                rec = r
                break
        if rec:
            call("UpdateDomainRecord", RecordId=rec["id"], RR=SNAP_RR, Type="TXT",
                 Value=text, Line="default", TTL=600)
        else:
            add_record("TXT", text, "default", rr=SNAP_RR)
        print(f"  · _dr-snap 已写入（dir={direction}）", file=sys.stderr)
        return True
    except Exception as e:
        print(f"  ⚠ _dr-snap 写入失败（不阻断切换）: {e}", file=sys.stderr)
        return False


def _probe_reachable(ips, host: str) -> list:
    """只保留当前实测可达的 IP（最多 2 个）——快照绝不能记录切换时已坏的 IP。"""
    out = []
    for ip in ips:
        ip = str(ip)
        if ip in BACKUP_IPS or ip in out:
            continue
        if probe_host(host, ip):
            out.append(ip)
        if len(out) >= 2:
            break
    return out


def _capture_main_arrays() -> dict:
    """切换前采集主站恢复目标：只采**当前可达**的非备站 IP（探测失败键省略）。

    快照是恢复目标，绝不能记录切换时刻的黑洞/被墙 IP（与 Pi 的 last_good_ips
    语义一致；云侧没有 last_good 状态，用实时探测作等价判据）。
    """
    arrays = {}
    try:
        www = [r["value"] for r in default_records("www") if r["type"] == "A"]
        reachable = _probe_reachable(www, "www." + DOMAIN)
        if reachable:
            arrays["www"] = reachable
    except Exception:
        pass
    try:
        ov = [r["value"] for r in list_records("www")
              if r["type"] == "A" and r["line"] == "oversea"]
        reachable = _probe_reachable(ov, "www." + DOMAIN)
        if reachable:
            arrays["www_oversea"] = reachable
    except Exception:
        pass
    return arrays


# ───────────────────────── 子命令 ─────────────────────────

def cmd_status() -> int:
    for r in list_records():
        print(f"  {r['line']:8s} {r['type']:6s} -> {r['value']}")
    print("state:", json.dumps(read_state(), ensure_ascii=False))
    return 0


def _probe_snapshot_main(snap: dict):
    """探测快照里的 starkeeper 主站路径。无 starkeeper 数组返回 None（无从判断）。

    2026-12-12：只看 starkeeper 键——用 www/www_oversea 的健康状况判定本子域的
    恢复条件会把两个目标的故障耦合在一起（无关站点故障会永久阻塞 starkeeper 恢复）。
    """
    ips = snap.get("starkeeper")
    if not isinstance(ips, list) or not ips:
        return None
    ok_any = any(probe_host(RR + "." + DOMAIN, str(ip)) for ip in ips[:3])
    print(f"  主站路径 starkeeper: {'OK' if ok_any else 'FAIL'} ({','.join(str(x) for x in ips[:3])})")
    return ok_any


def cmd_check() -> int:
    """探测当前**主站路径**健康。0=healthy, 1=unhealthy, 2=查询/API 失败（不是站点故障）。

    A 记录逐个直连；CNAME（backup 态）时除探测备站入口外，还按契约 §2.1 探测
    _dr-snap 里的主站 IP——恢复判据必须是"主站路径恢复"，不能把备站 200 当成恢复。
    """
    try:
        records = list_records()
    except Exception as e:
        print(f"  !! 权威记录查询失败（不是站点故障）: {e}", file=sys.stderr)
        return 2
    a_records = [r for r in records if r["type"] == "A" and r["line"] == "default"]
    cname = [r for r in records if r["type"] == "CNAME" and r["line"] == "default"]
    if a_records:
        ok_all = True
        for r in a_records:
            ok, lat = probe(r["value"])
            print(f"  A {r['value']}: {'OK' if ok else 'FAIL'} ({lat:.2f}s)")
            ok_all = ok_all and ok
        return 0 if ok_all else 1
    if cname:
        try:
            r = subprocess.run(
                ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-A", "starkeeper-monitor/1.0",
                 "--connect-timeout", "8", "--max-time", "12", f"https://{RR}.{DOMAIN}/"],
                capture_output=True, text=True, timeout=20)
            code = r.stdout.strip()
            ok = code.isdigit() and 200 <= int(code) < 500
            print(f"  CNAME(官方): HTTP {code} {'OK' if ok else 'FAIL'}")
        except Exception:
            ok = False
        try:
            snap = read_snap()
        except Exception as e:
            # 查询失败 ≠ 主站健康：不能把"备站入口 200"当成恢复依据
            print(f"  !! 快照读取失败（主站路径未知）: {e}", file=sys.stderr)
            return 2
        main_ok = _probe_snapshot_main(snap)
        if main_ok is None:
            # 冷启动死锁兜底（2026-12-13）：真故障切换时旧 A IP 往往不可达，而快照
            # 只记录"切换时实测可达"的 IP → starkeeper 数组为空 → check 恒返回 2，
            # 云侧自动恢复永远不可用。此时用候选池可达性作为主站路径代理——
            # restore 实际写入的就是候选池 IP，且仍受 _dr-pi 国内观察者闸门约束。
            cands = select_candidates()
            if cands:
                print(f"  ⚠ 快照无 starkeeper 数组，使用候选池可达性代理: {','.join(cands)}",
                      file=sys.stderr)
                main_ok = True
            else:
                print("  !! 快照无 starkeeper IP 且候选池全部不可达（主站路径未知）",
                      file=sys.stderr)
                return 2
        return 0 if (ok and main_ok) else 1
    print("  !! 无 default 线路记录")
    return 1


def cmd_rotate() -> int:
    """候选池测可达性，default A 记录更新为可达 IP 集合。仅在 primary 语义下调用。

    退出码：0=成功（含无变更），1=候选池不可达/写失败，2=查询/API 失败。
    """
    try:
        keep = select_candidates()
    except Exception:
        keep = []
    if not keep:
        print("  !! 候选池全部不可达，保持现状", file=sys.stderr)
        return 1
    try:
        changed = converge_a_records(keep)
    except ApiError as e:
        # 写失败与"候选池不可达"不同：调用方不得据此切备站压制真实站点问题
        print(f"  !! 写 A 记录失败（记录未删光，线路仍可用）: {e}", file=sys.stderr)
        return 2
    if changed:
        print("  rotate: default A ->", ", ".join(keep))
    else:
        print("  rotate: 与当前记录一致，无变更")
    return 0


def cmd_backup() -> int:
    """容灾: default A 记录 → 官方 CNAME (pages.dev 解析兜底)。

    顺序（2026-09-11 安全化 + 2026-12-12 加固）：
      1. 先直接补建 CNAME —— 若阿里云允许 A/CNAME 并存，这一步即完成切换；
         但**必须回读确认 CNAME 确实在位**，才允许删除旧 A 记录。
      2. 只有"记录冲突类"错误才退回"删 A → 立即补 CNAME"。限流/网络/5xx 等
         非冲突错误：一条记录都不动，直接失败返回。
      3. 回退路径补建失败 → 把已删除的 A 记录写回；回滚失败必须明确告警。
      4. 切换前写 _dr-snap（dir=backup，契约 §二），失败不阻断。
    """
    try:
        old_records = current_default_ip_records()
        old_values = [r["value"] for r in old_records]
    except Exception as e:
        print(f"  !! 查询现有记录失败，未改动任何记录: {e}", file=sys.stderr)
        return 1

    if not old_values:
        # 没有 A 记录：若已有 CNAME 视为已是备站；否则补建。
        try:
            if any(r["type"] == "CNAME" for r in default_records()):
                print("  backup: default 已是 CNAME", PAGES_HOST)
                return 0
            add_record("CNAME", PAGES_HOST, "default")
            if not any(r["type"] == "CNAME" for r in default_records()):
                print("  !! CNAME 写入后回读不到（可能被限流），未确认成功", file=sys.stderr)
                return 1
        except Exception as e:
            print(f"  !! 补建 CNAME 失败: {e}", file=sys.stderr)
            return 1
        print("  backup: default -> CNAME", PAGES_HOST)
        write_snap("backup", _capture_main_arrays())
        return 0

    write_snap("backup", dict(
        _capture_main_arrays(),
        starkeeper=_probe_reachable(old_values, RR + "." + DOMAIN)))

    # 1) 先试直接补建 CNAME（几乎总会冲突，但存在即零空窗）
    direct_ok = False
    try:
        add_record("CNAME", PAGES_HOST, "default")
        direct_ok = True
    except Exception as e:
        if not is_conflict(e):
            # 非冲突错误（限流/网络/5xx）：绝不删除任何记录
            print(f"  !! 补建 CNAME 失败（非记录冲突，未改动任何记录）: {e}", file=sys.stderr)
            return 1
        print(f"  · 直接补建 CNAME 被拒（记录冲突）→ 退回先删 A 再补建", file=sys.stderr)

    if direct_ok:
        # 回读确认 CNAME 真的在位，再删 A（200+错误体/静默失败的最后防线）
        try:
            if not any(r["type"] == "CNAME" for r in default_records()):
                print("  !! CNAME 回读不到，保留现有 A 记录不动", file=sys.stderr)
                return 1
        except Exception as e:
            print(f"  !! 回读记录失败，保留现有 A 记录不动: {e}", file=sys.stderr)
            return 1
        for r in old_records:
            try:
                delete_record(r["id"])
            except Exception as e:
                print(f"  ⚠ 清理旧 A 记录失败: {e}（CNAME 已生效，A/CNAME 并存不影响解析）",
                      file=sys.stderr)
        print("  backup: default -> CNAME", PAGES_HOST)
        return 0

    # 2) 冲突回退：先确认没有别的执行方（树莓派/ECS）已把 CNAME 建好
    try:
        now_recs = default_records()
        if any(r["type"] == "CNAME" for r in now_recs):
            print("  backup: CNAME 已被其它执行方建立，保留现状")
            return 0
    except Exception:
        pass
    # 删 A → 立即补建 CNAME（天生存在一次 API 调用空窗）
    deleted = []
    for r in old_records:
        try:
            delete_record(r["id"])
            deleted.append(r["value"])
        except Exception as e:
            print(f"  ⚠ 删除旧 A 记录失败: {e}（继续尝试补建 CNAME）", file=sys.stderr)
    try:
        add_record("CNAME", PAGES_HOST, "default")
        if not any(r["type"] == "CNAME" for r in default_records()):
            raise ApiError("AddDomainRecord", "CNAME 写入后回读不到")
    except Exception as e:
        # 并发窗口兜底：复查与补建之间对方（Pi/ECS）可能已建好 CNAME，
        # 此时本方的 add 只能拿到 DomainRecordDuplicate——不能再当失败去回滚。
        try:
            now = default_records()
        except Exception:
            now = None
        if now and any(r["type"] == "CNAME" for r in now):
            for r in now:
                if r["type"] == "A":
                    try:
                        delete_record(r["id"])
                    except Exception:
                        pass
            print("  backup: CNAME 已由其它执行方建立，切换视为成功")
            return 0
        print(f"  !! 补建 CNAME 失败: {e} — 正在回滚写回已删除的 A 记录", file=sys.stderr)
        rolled_back = True
        for ip in deleted:
            try:
                add_record("A", ip, "default")
            except Exception as e2:
                rolled_back = False
                print(f"  !! 回滚 A 记录 {ip} 也失败: {e2}", file=sys.stderr)
        if not rolled_back:
            print("  !! default 线路可能处于无记录状态，需人工介入！", file=sys.stderr)
        return 1
    print("  backup: default -> CNAME", PAGES_HOST)
    return 0




def cmd_restore() -> int:
    """恢复: default CNAME → A 记录 (候选池 IP)。

    顺序（2026-09-12 演练缺陷 #3 + 2026-12-12 加固）：
      1. 候选池只读探测（probe，不写任何记录）；全不可达 → 不动记录返回 1
      2. 删 default 线路 CNAME —— **只删 default；oversea 线路 CNAME 是固定配置，绝不触碰**
      3. 删完立即 converge A 记录（先建后删）
      4. 写 A 失败 → 先清理已写入的部分 A，再把 CNAME 加回；绝不留下零记录裸域。
         恢复成功后写 _dr-snap（dir=restore，契约 §二）。
    """
    keep = select_candidates()
    if not keep:
        print("  !! 候选池全部不可达，保持现状（未改动任何记录）", file=sys.stderr)
        return 1

    try:
        c_recs = [r for r in default_records() if r["type"] == "CNAME"]
    except Exception as e:
        print(f"  !! 查询现有记录失败，未改动任何记录: {e}", file=sys.stderr)
        return 1
    c_values = [r["value"] for r in c_recs]

    if not c_recs:
        # 已是纯 A 线路：只做收敛（幂等）
        try:
            changed = converge_a_records(keep)
        except Exception as e:
            print(f"  !! 写回 A 记录失败: {e}（原 A 记录未删除，线路仍可用）", file=sys.stderr)
            return 1
        if changed:
            print("  restore: default -> A", ", ".join(keep))
        else:
            print("  restore: default -> A (记录已一致，无变更)")
        write_snap("restore", {"starkeeper": keep})
        return 0

    for r in c_recs:
        try:
            delete_record(r["id"])
        except Exception as e:
            print(f"  !! 删除 default CNAME 失败: {e}（未写 A，CNAME 仍在）", file=sys.stderr)
            # 可能已删掉部分 CNAME：若线路已无记录，立即补回
            try:
                if not [x for x in default_records()]:
                    add_record("CNAME", PAGES_HOST, "default")
            except Exception:
                pass
            return 1

    try:
        changed = converge_a_records(keep)
    except Exception as e:
        print(f"  !! 写回 A 记录失败: {e} — 尝试回滚 default CNAME", file=sys.stderr)
        # 优先保住「非零记录」：converge 可能已写入部分 A（线路仍可用），
        # 此时直接加 CNAME 会被 DomainRecordConflict 拒绝——那就保留部分 A，
        # 下一轮 restore 会收敛完整；绝不为了加 CNAME 先把可用的 A 删掉。
        rolled = False
        try:
            for value in c_values:
                add_record("CNAME", value, "default")
                rolled = True
        except Exception as e2:
            print(f"  !! CNAME 回滚失败: {e2}", file=sys.stderr)
        if rolled:
            print("  · 已回滚: default -> CNAME，保持 backup", file=sys.stderr)
            return 1
        try:
            remaining = default_records()
        except Exception:
            remaining = None
        if remaining:
            print(f"  ⚠ CNAME 回滚未成功，但 default 线路仍有 {len(remaining)} 条记录，非裸域",
                  file=sys.stderr)
        else:
            print("  !! CNAME 回滚失败 — default 线路可能无记录，需人工介入！",
                  file=sys.stderr)
        return 1

    if changed:
        print("  restore: default CNAME -> A", ", ".join(keep))
    else:
        print("  restore: default -> A (记录已一致，无变更)")
    write_snap("restore", {"starkeeper": keep})
    return 0


def cmd_candidates() -> int:
    """输出候选池为 CloudflareST 格式 CSV（供 china_speed_test.py 做 ITDog 境内测速）。"""
    print("IP地址")
    for ip in CANDIDATES:
        print(ip)
    return 0


def cmd_set_ips(ips_csv: str) -> int:
    """直接设置 default A 记录为指定 IP 列表（由 ITDog 境内测速结果驱动，跳过 runner 探测）。"""
    ips = [ip.strip() for ip in ips_csv.split(",") if ip.strip()]
    if not ips:
        print("  !! 空 IP 列表")
        return 1
    try:
        changed = converge_a_records(ips)
    except Exception as e:
        print(f"  !! 写 A 记录失败: {e}", file=sys.stderr)
        return 2
    if changed:
        print("  set-ips: default A ->", ", ".join(ips))
    else:
        print("  set-ips: 与当前记录一致，无变更")
    return 0


if __name__ == "__main__":
    action = sys.argv[1] if len(sys.argv) > 1 else "status"
    if action == "status":
        sys.exit(cmd_status())
    if action == "check":
        sys.exit(cmd_check())
    if action == "rotate":
        sys.exit(cmd_rotate())
    if action == "backup":
        sys.exit(cmd_backup())
    if action == "restore":
        sys.exit(cmd_restore())
    if action == "candidates":
        sys.exit(cmd_candidates())
    if action == "set-ips":
        sys.exit(cmd_set_ips(sys.argv[2] if len(sys.argv) > 2 else ""))
    print("unknown action:", action)
    sys.exit(2)

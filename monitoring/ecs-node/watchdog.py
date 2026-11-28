#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ECS 主站探活守护 —— 每 30 秒一次 HTTP 探活（容灾观察者，只读不写 DNS）

职责
  - 每 30s 对 https://www.chenxiuniverse.top/ 做一次 HTTP 探活（带监控 UA，
    站点 middleware 会 403 掉默认 UA）。
  - 单次失败立即重试一次（避免边缘抖动误判）；连续 4 次 tick 失败（≈2 分钟）
    且本机外网正常 → 判「主站宕机」，按既定口径推 Server酱；恢复后只记日志
    （成功消息不推微信，沿用 2026-10-25 的四类告警口径）。
  - 宕机期间每 60 分钟重提醒一次，避免刷屏。
  - 每小时一个桶记录 ticks/ok/fail/skip，保留 8 天，供日报/周报计算
    30 秒级可用率（日报 08:00 读最近 24h，周报读最近 7d）。
  - 本机网络异常（连不通 223.5.5.5:53）时只记 SELF-NET-DOWN，不判主站宕机。

不做 DNS 切换：切换执行器仍是树莓派 dr_agent（契约见 DR-OBSERVER-CONTRACT.md）。
本守护只负责「更快发现 + 更快告警」，避免两台机器同时写 DNS 打架。

纯标准库。systemd 常驻：/etc/systemd/system/site-watch.service
"""

import json
import os
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime

MAIN_URL = "https://www.chenxiuniverse.top/"
UA = "chenxiuniverse-monitor/1.0 (ecs-watchdog)"
TICK = 30                      # 秒
TIMEOUT = 8
RETRY_DELAY = 2.5
FAIL_TO_DOWN = 4               # 连续失败 4 个 tick ≈ 2 分钟判宕机
OK_TO_UP = 3                   # 连续成功 3 个 tick ≈ 90 秒判恢复
REALERT = 3600                 # 宕机持续时每 60 分钟重提醒
STATE_DIR = "/opt/watchdog"
STATE = STATE_DIR + "/state.json"
LOG = "/var/log/site-watch.log"
PUSH_ENV = "/etc/morning-push.env"
PROBE_STATE = "/opt/probe/state_v3.json"   # 5 分钟站点探针的 state（互看门狗，2026-11-28）
PROBE_STALE = 900                          # 15 分钟未更新视为探针停摆
PROBE_REALERT = 3600
BUCKET_KEEP = 8 * 86400        # 8 天

ctx = ssl.create_default_context()


def log(msg):
    line = time.strftime("%Y-%m-%d %H:%M:%S") + " " + msg
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")
        if os.path.getsize(LOG) > 2_000_000:
            with open(LOG, encoding="utf-8") as f:
                tail = f.readlines()[-4000:]
            with open(LOG, "w", encoding="utf-8") as f:
                f.writelines(tail)
    except OSError:
        print(line, file=sys.stderr)


def load_state():
    try:
        with open(STATE, encoding="utf-8") as f:
            return json.load(f)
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


def sendkey():
    try:
        with open(PUSH_ENV, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line.startswith("SENDKEY=") and not line.startswith("#"):
                    return line.split("=", 1)[1].strip().strip("\"'") or None
    except OSError:
        return None
    return None


def notify(title, body):
    key = sendkey()
    if not key:
        log("NOTIFY-FAIL no SENDKEY")
        return False
    try:
        import urllib.parse
        data = urllib.parse.urlencode({"title": title, "desp": body}).encode()
        req = urllib.request.Request(
            "https://sctapi.ftqq.com/%s.send" % key, data=data,
            headers={"User-Agent": "ecs-watchdog/1.0"})
        with urllib.request.urlopen(req, timeout=10) as r:
            log("NOTIFY %d [主站宕机] %s" % (r.status, title))
            return r.status == 200
    except Exception as e:
        log("NOTIFY-FAIL %s" % e)
        return False


def probe_once():
    """返回 (ok, latency_ms, detail)。"""
    t0 = time.monotonic()
    try:
        req = urllib.request.Request(MAIN_URL, headers={
            "User-Agent": UA, "Cache-Control": "no-cache", "Accept": "text/html,*/*"})
        with urllib.request.urlopen(req, timeout=TIMEOUT, context=ctx) as r:
            code = r.status
            r.read(2048)
        ms = int((time.monotonic() - t0) * 1000)
        if code < 400:
            return True, ms, "HTTP %d" % code
        return False, ms, "HTTP %d" % code
    except urllib.error.HTTPError as e:
        ms = int((time.monotonic() - t0) * 1000)
        return False, ms, "HTTP %d" % e.code
    except Exception as e:
        ms = int((time.monotonic() - t0) * 1000)
        return False, ms, "%s: %s" % (type(e).__name__, e)


def self_net_ok():
    """本机外网对照：连 223.5.5.5:53。"""
    try:
        s = socket.create_connection(("223.5.5.5", 53), timeout=4)
        s.close()
        return True
    except OSError:
        return False


def bucket(st, now, field):
    hour = int(now // 3600 * 3600)
    b = st.setdefault("buckets", {}).setdefault(str(hour), {"t": 0, "ok": 0, "fail": 0, "skip": 0})
    b["t"] += 1
    if field in ("ok", "fail", "skip"):
        b[field] += 1
    cutoff = int((now - BUCKET_KEEP) // 3600 * 3600)
    for k in [k for k in st["buckets"] if int(k) < cutoff]:
        st["buckets"].pop(k, None)


def check_probe(st, now):
    """反向看门狗：5 分钟站点探针停摆时告警（probe 侧同样检查 watchdog）。

    两者都跑在 1Panel 调度下，互为补充但覆盖不到 1Panel 整体挂掉——那需要外部
    第三方观察（2026-11-28 审计遗留，建议由树莓派读 /_server_status 兜底）。
    """
    try:
        age = int(now - os.path.getmtime(PROBE_STATE))
    except OSError:
        age = 10 ** 9
    if age > PROBE_STALE:
        if now - float(st.get("probe_alert", 0) or 0) >= PROBE_REALERT:
            st["probe_alert"] = now
            notify("服务器故障: 站点探针停摆",
                   "probe state %d 秒未更新（阈值 %d 秒）。CVE/磁盘/服务/DNS 漂移告警可能已静默。"
                   % (age, PROBE_STALE))
            log("PROBE-STALE %ds 未更新，已告警" % age)
    elif st.get("probe_alert"):
        st["probe_alert"] = 0
        log("PROBE-RECOVERED 站点探针恢复")


def tick(st):
    now = time.time()
    ok, ms, detail = probe_once()
    retried = False
    if not ok:
        time.sleep(RETRY_DELAY)
        ok, ms, detail = probe_once()
        retried = True

    st.setdefault("buckets", {})
    if ok:
        bucket(st, now, "ok")
        st["consecutive_ok"] = st.get("consecutive_ok", 0) + 1
        st["consecutive_fail"] = 0
        st["last_ok"] = now
        st["last_latency_ms"] = ms
        st["last_error"] = ""
        if st.get("state") == "down":
            down_for = int(now - st.get("down_since", now))
            st["state"] = "up"
            st["down_since"] = 0
            log("SITE-UP 主站恢复 · 宕机持续 %ds · 本轮 %dms%s" % (down_for, ms, " (重试后)" if retried else ""))
        elif not st.get("state"):
            st["state"] = "up"
        log("UP %dms%s" % (ms, " (重试后)" if retried else ""))
        return

    # 探活失败：先看是不是自己断网
    net_ok = self_net_ok()
    if not net_ok:
        bucket(st, now, "skip")
        st["consecutive_ok"] = 0
        log("SELF-NET-DOWN 探活失败且本机外网不通（不算主站故障）· %s" % detail)
        return

    bucket(st, now, "fail")
    st["consecutive_ok"] = 0
    st["consecutive_fail"] = st.get("consecutive_fail", 0) + 1
    st["last_fail"] = now
    st["last_error"] = detail
    log("FAIL %dms %s · 连续 %d 次" % (ms, detail, st["consecutive_fail"]))

    if st.get("state") != "down" and st["consecutive_fail"] >= FAIL_TO_DOWN:
        st["state"] = "down"
        st["down_since"] = now
        st["last_alert"] = now
        log("SITE-DOWN 判定主站宕机（连续 %d 次失败）" % st["consecutive_fail"])
        notify("主站宕机: www.chenxiuniverse.top 连续 %d 次探活失败" % st["consecutive_fail"],
               "ECS 机房节点 30 秒级探活（www.chenxiuniverse.top）连续 %d 次失败。\n"
               "最后错误：%s\n开始时间：%s\n\n"
               "容灾执行仍由树莓派 dr_agent 判定（本节点只负责快速发现与告警）。"
               % (st["consecutive_fail"], detail,
                  datetime.fromtimestamp(now).strftime("%Y-%m-%d %H:%M:%S")))
    elif st.get("state") == "down" and now - st.get("last_alert", 0) >= REALERT:
        st["last_alert"] = now
        log("SITE-DOWN 持续，重提醒")
        notify("主站宕机持续: www.chenxiuniverse.top 仍不可用",
               "已持续 %d 分钟。最后错误：%s"
               % (int((now - st.get("down_since", now)) // 60), detail))


def main():
    os.makedirs(STATE_DIR, exist_ok=True)
    st = load_state()
    st["updated"] = time.time()
    log("START ecs-watchdog TICK=%ds FAIL_TO_DOWN=%d OK_TO_UP=%d" % (TICK, FAIL_TO_DOWN, OK_TO_UP))
    while True:
        t0 = time.monotonic()
        try:
            tick(st)
        except Exception as e:
            log("TICK-ERROR %s: %s" % (type(e).__name__, e))
        try:
            check_probe(st, time.time())
        except Exception as e:
            log("PROBE-CHECK-ERROR %s: %s" % (type(e).__name__, e))
        st["updated"] = time.time()
        save_state(st)
        elapsed = time.monotonic() - t0
        time.sleep(max(1.0, TICK - elapsed))


def run_once():
    os.makedirs(STATE_DIR, exist_ok=True)
    st = load_state()
    try:
        tick(st)
    except Exception as e:
        log("TICK-ERROR %s: %s" % (type(e).__name__, e))
    try:
        check_probe(st, time.time())
    except Exception as e:
        log("PROBE-CHECK-ERROR %s: %s" % (type(e).__name__, e))
    st["updated"] = time.time()
    save_state(st)


if __name__ == "__main__":
    if "--once" in sys.argv:
        run_once()
    else:
        main()

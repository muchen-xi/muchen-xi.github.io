# -*- coding: utf-8 -*-
"""ecs_dr.py 离线单元回归（2026-11-28 审计修复）。

纯标准库、不联网：用假 alidns_rpc 模块替换后 import 生产文件，验证
  1) 快照裁剪不再先丢 starkeeper；
  2) set_cname / set_a_from_cname 先建后删、失败回滚、绝不留零记录；
  3) maybe_restore 无目标早退，不写快照不推「已恢复」；
  4) one_round API 失败计数/告警并落盘。

跑法: python monitoring/tests/test_ecs_dr_units.py
"""
import json
import os
import sys
import types
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
ECSDIR = REPO / "monitoring" / "ecs-node"

FAILS = []


def check(cond, label):
    print(("✅ " if cond else "❌ ") + label)
    if not cond:
        FAILS.append(label)


class FakeAli(object):
    def __init__(self):
        self.recs = []          # dicts: RecordId, RR, Type, Line, Value
        self.calls = []
        self.txt = {}
        self.fault = None       # dict(action=, rtype=, count=, msg=)

    def _maybe_fail(self, action, params):
        f = self.fault
        if not f or f["action"] != action:
            return
        if f.get("rtype") and (params.get("Type") or "").upper() != f["rtype"].upper():
            return
        if f.get("count") is not None and f["count"] <= 0:
            return
        if f.get("count") is not None:
            f["count"] -= 1
        raise RuntimeError(f.get("msg") or "injected fault")

    def describe_records(self, domain, rr, rtype=""):
        out = [dict(r) for r in self.recs if r["RR"] == rr]
        if rtype:
            out = [r for r in out if r["Type"].upper() == rtype.upper()]
        return out

    def call(self, action, params=None, **kw):
        params = params or {}
        self.calls.append((action, dict(params)))
        self._maybe_fail(action, params)
        if action == "DeleteDomainRecord":
            self.recs = [r for r in self.recs if r["RecordId"] != params["RecordId"]]
        elif action == "AddDomainRecord":
            self.recs.append({"RecordId": "n%d" % len(self.recs), "RR": params["RR"],
                              "Type": params["Type"].upper(), "Line": params.get("Line") or "default",
                              "Value": params["Value"]})
        elif action == "UpdateDomainRecord":
            for r in self.recs:
                if r["RecordId"] == params["RecordId"]:
                    r["Value"] = params["Value"]
        return {}

    def set_a_records(self, rr, line, ips, domain, ttl=600):
        """与生产 alidns_rpc.set_a_records 同语义：值保留收敛（无位置式重复 Update）。"""
        ours = [r for r in self.recs if r["RR"] == rr and r["Type"] == "A" and r["Line"] == line]
        if sorted(r["Value"] for r in ours) == sorted(ips):
            return False
        missing = list(ips)
        spare = []
        for r in ours:
            if r["Value"] in missing:
                missing.remove(r["Value"])
            else:
                spare.append(r)
        for i, ip in enumerate(missing):
            if i < len(spare):
                self.call("UpdateDomainRecord", {"RecordId": spare[i]["RecordId"], "Value": ip})
            else:
                self.call("AddDomainRecord", {"RR": rr, "Type": "A", "Line": line, "Value": ip})
        for r in spare[len(missing):]:
            self.call("DeleteDomainRecord", {"RecordId": r["RecordId"]})
        return True

    def set_txt(self, name, value, domain):
        self.txt[name] = value

    def get_txt(self, name, domain):
        return self.txt.get(name)


def load_ecs(ali):
    """在干净模块命名空间里导入 ecs_dr.py（替换 alidns_rpc）。"""
    stub = types.ModuleType("alidns_rpc")
    stub.set_a_records = ali.set_a_records
    stub.call = ali.call
    stub.describe_records = ali.describe_records
    stub.set_txt = ali.set_txt
    stub.get_txt = ali.get_txt
    sys.modules["alidns_rpc"] = stub
    for name in ("ecs_dr",):
        sys.modules.pop(name, None)
    sys.path.insert(0, str(ECSDIR))
    import ecs_dr  # noqa: E402
    ecs_dr.ali = ali
    ecs_dr.notify = lambda t, b: False   # 单测不真的发通知
    return ecs_dr


def test_snap_keeps_starkeeper():
    ali = FakeAli()
    dr = load_ecs(ali)
    # 真实 CF 优选 IP 长度（3 段 1-3 位）：5/线 自然超过 255 字节，必须真正进入裁剪分支
    st = {"last_good_ips": {
        "www": ["104.21.83.212", "172.67.70.227", "162.159.4.85", "104.26.9.252", "104.17.135.151"],
        "www_oversea": ["104.21.83.213", "172.67.70.228", "162.159.4.86", "104.26.9.253", "104.17.135.152"],
        "starkeeper": ["104.21.83.214", "172.67.70.229", "162.159.4.87", "104.26.9.254", "104.17.135.153"],
    }}
    dr.write_snap("backup", dr.snapshot_arrays(st))
    value = ali.txt.get("_dr-snap.chenxiuniverse.top")
    check(bool(value), "快照已写入")
    data = json.loads(value)
    check(len(value.encode("utf-8")) <= 255, "快照 ≤255 字节（%d）" % len(value.encode("utf-8")))
    check("starkeeper" in data and data["starkeeper"], "快照保留 starkeeper 恢复目标")
    check(all(len(data.get(k) or []) <= 2 for k in ("www", "www_oversea", "starkeeper")),
          "裁剪：三数组各不超过 2 条（%s）" % {k: len(data.get(k) or []) for k in
                                              ("www", "www_oversea", "starkeeper")})


def test_set_cname_add_first():
    ali = FakeAli()
    dr = load_ecs(ali)
    ali.recs = [{"RecordId": "r1", "RR": "starkeeper", "Type": "A",
                 "Line": "default", "Value": "1.1.1.1"}]
    ali.fault = {"action": "AddDomainRecord", "rtype": "CNAME", "count": None,
                 "msg": "HTTP 400 Throttling.User"}
    try:
        dr.set_cname("starkeeper", "default", "x.pages.dev")
        check(False, "非冲突 Add 失败应抛异常")
    except Exception:
        pass
    check([r["Type"] for r in ali.recs] == ["A"], "非冲突 Add 失败：A 记录一条不动")
    # 冲突类：先删后补；第二次 Add 仍失败 → 回滚 A，结束状态非空
    ali.recs = [{"RecordId": "r1", "RR": "starkeeper", "Type": "A",
                 "Line": "default", "Value": "1.1.1.1"}]
    ali.fault = {"action": "AddDomainRecord", "rtype": "CNAME", "count": None,
                 "msg": "HTTP 400 DomainRecordConflict"}
    try:
        dr.set_cname("starkeeper", "default", "x.pages.dev")
        check(False, "冲突退化二次失败应抛异常")
    except Exception:
        pass
    check(bool(ali.recs), "冲突退化失败：回滚后不是零记录")
    check(any(r["Type"] == "A" for r in ali.recs), "冲突退化失败：原 A 已回滚")


def test_set_a_from_cname_rollback():
    ali = FakeAli()
    dr = load_ecs(ali)
    ali.recs = [{"RecordId": "c1", "RR": "starkeeper", "Type": "CNAME",
                 "Line": "default", "Value": "x.pages.dev"}]
    ali.fault = {"action": "AddDomainRecord", "rtype": "A", "count": None,
                 "msg": "HTTP 400 Throttling.User"}
    try:
        dr.set_a_from_cname("starkeeper", "default", ["9.9.9.9"])
        check(False, "写 A 失败应抛异常")
    except Exception:
        pass
    check(bool(ali.recs), "写 A 失败：回滚后不是零记录")
    check(any(r["Type"] == "CNAME" for r in ali.recs), "写 A 失败：CNAME 已回滚")


def test_restore_no_target():
    ali = FakeAli()
    dr = load_ecs(ali)
    st = {"streak": 3}
    res = {"mode": "mixed", "net": "ok", "target_modes": {"www": "primary", "starkeeper": "empty"},
           "snap": {"ts": "2026-01-01T00:00:00Z", "www": ["1.1.1.1"]}}
    dr.peer_verdict = lambda name: "absent"
    before = len(ali.txt)
    ok = dr.maybe_restore(st, res, live=True)
    check(ok is False, "无恢复目标 → 返回 False")
    check(len(ali.txt) == before, "无恢复目标 → 不写快照")
    check(st.get("streak") == 3, "无恢复目标 → 不清计数")


def test_api_error_streak():
    ali = FakeAli()
    dr = load_ecs(ali)
    alerts = []
    dr.notify = lambda t, b: alerts.append(t) or True
    st = {}
    dr.full_probe = lambda st, live: None
    dr.save_state = lambda st: None
    dr.one_round(st, live=True)
    check(st.get("api_error_streak") == 1, "API 失败第 1 轮计数=1 且不告警")
    check(not alerts, "第 1 轮不发信")
    dr.one_round(st, live=True)
    check(st.get("api_error_streak") == 2 and alerts, "第 2 轮告警")


def test_per_target_gate():
    """2026-12-12：www=primary + starkeeper=backup 时，www 连续不健康必须仍能切换。"""
    ali = FakeAli()
    dr = load_ecs(ali)
    dr.notify = lambda t, b: True
    ali.recs = [
        {"RecordId": "w1", "RR": "www", "Type": "A", "Line": "default", "Value": "104.26.8.55"},
        {"RecordId": "w2", "RR": "www", "Type": "A", "Line": "oversea", "Value": "104.19.184.186"},
        {"RecordId": "h1", "RR": "health", "Type": "A", "Line": "default", "Value": "104.17.135.151"},
        {"RecordId": "s1", "RR": "starkeeper", "Type": "A", "Line": "default", "Value": "172.64.52.95"},
    ]
    st = {"target_stats": {"www": {"mode": "primary", "fails": 3, "streak": 0},
                           "starkeeper": {"mode": "backup", "fails": 0, "streak": 0}},
          "last_good_ips": {"www": ["104.26.8.55"], "www_oversea": ["104.19.184.186"],
                            "starkeeper": ["172.64.52.95"]}}
    res = {"mode": "mixed", "net": "ok",
           "target_modes": {"www": "primary", "starkeeper": "backup"}}
    # stub 探测：只要求切换执行路径
    dr.verify_ips = lambda ips, host: list(ips)
    dr.set_cname = lambda rr, line, target: (_ for _ in ()).throw(AssertionError("不应切 starkeeper"))
    ok = dr.maybe_switch(st, res, live=True)
    check(ok is True, "按目标判定：starkeeper=backup 不阻止 www 切换")
    www_default = [r["Value"] for r in ali.recs if r["RR"] == "www" and r["Line"] == "default"]
    check(www_default == ["76.76.21.21"], "www 已切到备站 IP（%s）" % www_default)
    stark = [r["Value"] for r in ali.recs if r["RR"] == "starkeeper"]
    check(stark == ["172.64.52.95"], "starkeeper 记录未被触碰（%s）" % stark)
    check(st["target_stats"]["www"]["fails"] == 0, "切换成功后仅重置该目标 fails")


def test_bare_line_guard():
    """CNAME 回滚链自身失败 → 线路零记录时必须发「裸域」告警。"""
    ali = FakeAli()
    dr = load_ecs(ali)
    alerts = []
    dr.notify_dedup = lambda st, sig, title, body, cooldown=1800: alerts.append(title) or True
    dr.notify = lambda t, b: True
    ali.recs = [{"RecordId": "r1", "RR": "starkeeper", "Type": "A",
                 "Line": "default", "Value": "1.1.1.1"}]
    # 所有 Add（CNAME 补建 + A 回滚）都失败 —— 冲突类触发退化路径
    ali.fault = {"action": "AddDomainRecord", "rtype": None, "count": None,
                 "msg": "HTTP 400 DomainRecordConflict"}
    st = {"target_stats": {"starkeeper": {"mode": "primary", "fails": 3, "streak": 0}},
          "last_good_ips": {"starkeeper": ["1.1.1.1"]}}
    res = {"mode": "primary", "net": "ok",
           "target_modes": {"www": "primary", "starkeeper": "primary"}}
    dr.maybe_switch(st, res, live=True)
    check(not ali.recs, "故障注入后线路零记录（测试前提）")
    check(any("无记录" in t or "裸域" in t for t in alerts),
          "零记录必须发裸域告警（%s）" % alerts)


def test_target_verdict_and_stats():
    ali = FakeAli()
    dr = load_ecs(ali)
    check(dr._target_verdict("backup", [], "ok") == "unknown", "目标判定：backup 无快照 IP → unknown")
    check(dr._target_verdict("empty", [], "ok") == "unhealthy", "目标判定：empty → unhealthy")
    check(dr._target_verdict("primary", [False], "ok") == "unhealthy",
          "目标判定：整线所有 IP 不可达 → unhealthy")
    check(dr._target_verdict("primary", [True], "ok") == "healthy",
          "目标判定：线路有任一 IP 可达 → healthy（单 IP 抖动不算整线故障）")
    check(dr._target_verdict("primary", [True, False], "ok") == "unhealthy",
          "目标判定：多线路时任一线路全挂 → unhealthy")
    check(dr._target_verdict("primary", [True], "broken") == "unknown",
          "目标判定：自身网络异常 → unknown")
    st = {}
    dr.update_target_stats(st, {"www": "primary"}, {"www": "unhealthy"})
    check(st["target_stats"]["www"]["fails"] == 1, "目标计数：不健康 +1")
    dr.update_target_stats(st, {"www": "primary"}, {"www": "unknown"})
    check(st["target_stats"]["www"]["fails"] == 1, "目标计数：unknown 冻结")
    dr.update_target_stats(st, {"www": "backup"}, {"www": "healthy"})
    check(st["target_stats"]["www"]["fails"] == 0 and st["target_stats"]["www"]["mode"] == "backup",
          "目标计数：mode 迁移归零")


def test_mode_starkeeper_type_based():
    ali = FakeAli()
    dr = load_ecs(ali)
    ali.recs = [{"RecordId": "r1", "RR": "starkeeper", "Type": "A",
                 "Line": "default", "Value": "185.199.108.153"}]
    mode, _ = dr.mode_starkeeper()
    check(mode == "primary", "mode_starkeeper：A 记录即 primary（与契约/云侧一致，不看 IP 取值）")


def test_probe_code_zero_is_unreachable():
    """2026-12-13 回归：'000'（探测层不可达哨兵）绝不能当健康码。

    int('000') == 0 < 500 —— 旧判据会把整站黑洞判成 healthy，切换永不触发，
    恢复时还会把黑洞 IP 当"已验证"写回 DNS。
    """
    ali = FakeAli()
    dr = load_ecs(ali)
    check(dr._code_ok("000") is False, "_code_ok：000 → 不可达")
    check(dr._code_ok("200") and dr._code_ok("404") and dr._code_ok("301"),
          "_code_ok：2xx/3xx/4xx → 可达")
    check(dr._code_ok("503") is False and dr._code_ok("000") is False,
          "_code_ok：5xx/000 → 不健康")
    orig = dr.probe_ip
    try:
        dr.probe_ip = lambda ip, host: (ip, "000", 5)
        check(dr.probe_line(["1.1.1.1", "2.2.2.2"], "h")["healthy"] is False,
              "probe_line：所有 IP 000 → 线路不健康")
        check(dr.verify_ips(["1.1.1.1"], "h") == [], "verify_ips：000 不算已验证")
        dr.probe_ip = lambda ip, host: (ip, "200", 5)
        check(dr.verify_ips(["1.1.1.1"], "h") == ["1.1.1.1"], "verify_ips：200 通过")
    finally:
        dr.probe_ip = orig


def main():
    # ecs_dr 模块级常量依赖 /opt 路径，仅做函数级调用，不启动服务
    for fn in (test_snap_keeps_starkeeper, test_set_cname_add_first,
               test_set_a_from_cname_rollback, test_restore_no_target,
               test_api_error_streak, test_per_target_gate, test_bare_line_guard,
               test_target_verdict_and_stats, test_mode_starkeeper_type_based,
               test_probe_code_zero_is_unreachable):
        print("── %s" % fn.__name__)
        fn()
    print("=" * 60)
    if FAILS:
        print("❌ %d 项失败" % len(FAILS))
        return 1
    print("✅ 全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())

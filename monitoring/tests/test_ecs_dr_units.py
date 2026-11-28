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
        ours = [r for r in self.recs if r["RR"] == rr and r["Type"] == "A" and r["Line"] == line]
        if sorted(r["Value"] for r in ours) == sorted(ips):
            return False
        for i, ip in enumerate(ips):
            if i < len(ours):
                self.call("UpdateDomainRecord", {"RecordId": ours[i]["RecordId"], "Value": ip})
            else:
                self.call("AddDomainRecord", {"RR": rr, "Type": "A", "Line": line, "Value": ip})
        for r in ours[len(ips):]:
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
    st = {"last_good_ips": {
        "www": ["1.1.1.%d" % i for i in range(1, 6)],
        "www_oversea": ["2.2.2.%d" % i for i in range(1, 6)],
        "starkeeper": ["3.3.3.%d" % i for i in range(1, 6)],
    }}
    dr.write_snap("backup", dr.snapshot_arrays(st))
    value = ali.txt.get("_dr-snap.chenxiuniverse.top")
    check(bool(value), "快照已写入")
    data = json.loads(value)
    check(len(value.encode("utf-8")) <= 255, "快照 ≤255 字节（%d）" % len(value.encode("utf-8")))
    check("starkeeper" in data and data["starkeeper"], "快照保留 starkeeper 恢复目标")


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


def main():
    # ecs_dr 模块级常量依赖 /opt 路径，仅做函数级调用，不启动服务
    for fn in (test_snap_keeps_starkeeper, test_set_cname_add_first,
               test_set_a_from_cname_rollback, test_restore_no_target,
               test_api_error_streak):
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

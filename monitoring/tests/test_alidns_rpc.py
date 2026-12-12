#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""alidns_rpc.py 离线回归（2026-12-13 第三轮审计补齐）。

纯标准库、零真实网络：mock_alidns 内嵌 HTTP 服务 + ALI_ENDPOINT 覆盖。
覆盖生产实现里被 ECS/ipopt 依赖、此前只被手写复刻替代的语义：
  1) 值保留收敛（避免位置式 Update 撞 DomainRecordDuplicate）
  2) HTTP 200 + Code 错误体必须抛错
  3) 只读调用瞬时故障重试 3 次；写调用绝不重试
跑法：python monitoring/tests/test_alidns_rpc.py
"""
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "monitoring" / "scripts"))
sys.path.insert(0, str(HERE))

import mock_alidns  # noqa: E402

FAILS = []


def check(cond, label):
    print(("✅ " if cond else "❌ ") + label)
    if not cond:
        FAILS.append(label)


def main():
    srv = mock_alidns.start_mock()
    old_env = {k: os.environ.get(k) for k in ("ALI_ENDPOINT", "ALI_KEY_ID", "ALI_KEY_SECRET")}
    os.environ["ALI_ENDPOINT"] = srv.url
    os.environ["ALI_KEY_ID"] = "mock-ak"
    os.environ["ALI_KEY_SECRET"] = "mock-secret"
    try:
        import alidns_rpc as ali
        domain = "chenxiuniverse.top"

        # ── 1. 值保留收敛：目标 IP 已在位时不触发 DomainRecordDuplicate ──
        srv.set_record("www", "A", "default", "1.1.1.1")
        srv.set_record("www", "A", "default", "2.2.2.2")
        err = None
        try:
            changed = ali.set_a_records("www", "default", ["2.2.2.2", "9.9.9.9"], domain)
        except Exception as e:
            err = e
            changed = None
        vals = sorted(r["Value"] for r in srv.get_all("www", "A", "default"))
        check(err is None and changed is True, "set_a_records：目标已在位不撞重复（%r）" % err)
        check(vals == ["2.2.2.2", "9.9.9.9"], "set_a_records：最终集合正确（%s）" % vals)

        # ── 2. HTTP 200 + Code 错误体必须抛错 ──
        srv.set_fault("AddDomainRecord", code="Throttling.User", message="flow control",
                      http_status=200, count=1)
        err = None
        try:
            ali.call("AddDomainRecord", {"DomainName": domain, "RR": "www", "Type": "A",
                                         "Value": "8.8.8.8", "Line": "default"})
        except RuntimeError as e:
            err = e
        check(err is not None and "Throttling.User" in str(err),
              "call()：HTTP 200 + Code 必须抛错（%r）" % err)

        # ── 3. 只读重试：单次 5xx → 重试后成功；写不重试 ──
        srv.clear_faults()
        srv.clear_calls()
        srv.set_fault("DescribeDomainRecords", code="InternalError", http_status=500, count=1)
        try:
            ok = True
            ali.describe_records(domain, "www", "A")
        except Exception:
            ok = False
        check(ok, "只读调用：瞬时 5xx 重试后成功")
        check(srv.calls("DescribeDomainRecords") >= 2,
              "只读调用：确实重试了（calls=%d）" % srv.calls("DescribeDomainRecords"))

        srv.clear_faults()
        srv.clear_calls()
        srv.set_fault("AddDomainRecord", code="InternalError", http_status=500, count=1)
        err = None
        try:
            ali.call("AddDomainRecord", {"DomainName": domain, "RR": "www", "Type": "A",
                                         "Value": "7.7.7.7", "Line": "default"})
        except RuntimeError as e:
            err = e
        check(err is not None and srv.calls("AddDomainRecord") == 1,
              "写调用：5xx 不重试（calls=%d）" % srv.calls("AddDomainRecord"))
    finally:
        srv.stop()
        for k, v in old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    print("=" * 60)
    if FAILS:
        print("❌ %d 项失败" % len(FAILS))
        return 1
    print("✅ 全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())

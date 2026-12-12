#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""update-dns.py 容灾守卫离线测试（2026-12-13 第三轮审计补齐）。

只覆盖守卫语义（不触网、不装阿里云 SDK）：
  1) .failover_count.json / starkeeper_state.json 的 mode 为 backup/mixed/empty 都跳过
  2) 权威推导失败时 derive_mode_from_board 返回 None（main 里据此 fail-closed 冻结）
跑法：python monitoring/tests/test_update_dns.py
"""
import importlib.util
import json
import shutil
import sys
import tempfile
import types
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
SCRIPT = REPO / "monitoring" / "scripts" / "update-dns.py"

FAILS = []


def check(cond, label):
    print(("✅ " if cond else "❌ ") + label)
    if not cond:
        FAILS.append(label)


def _stub_modules():
    """注入最小 alibabacloud 桩，避免依赖真实 SDK。"""
    pkg = types.ModuleType("alibabacloud_alidns20150109")
    client_mod = types.ModuleType("alibabacloud_alidns20150109.client")
    models_mod = types.ModuleType("alibabacloud_alidns20150109.models")

    class Client(object):
        def __init__(self, config=None):
            pass

    class _Obj(object):
        def __init__(self, **kw):
            self.__dict__.update(kw)

    client_mod.Client = Client
    for name in ("DescribeDomainRecordInfoRequest", "UpdateDomainRecordRequest",
                 "AddDomainRecordRequest", "DeleteDomainRecordRequest"):
        setattr(models_mod, name, _Obj)
    tea = types.ModuleType("alibabacloud_tea_openapi")
    tea_models = types.ModuleType("alibabacloud_tea_openapi.models")
    tea_models.Config = _Obj
    tea.models = tea_models
    sys.modules.update({
        "alibabacloud_alidns20150109": pkg,
        "alibabacloud_alidns20150109.client": client_mod,
        "alibabacloud_alidns20150109.models": models_mod,
        "alibabacloud_tea_openapi": tea,
        "alibabacloud_tea_openapi.models": tea_models,
    })


def load_module(tmp_root):
    _stub_modules()
    spec = importlib.util.spec_from_file_location("update_dns", str(SCRIPT))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    # 模块内 `Path(__file__).resolve().parent.parent` 指向仓库根：
    # 把 __file__ 改到临时假仓库里，守卫读的就是临时状态文件。
    fake_scripts = tmp_root / "monitoring" / "scripts"
    fake_scripts.mkdir(parents=True, exist_ok=True)
    mod.__file__ = str(fake_scripts / "update-dns.py")
    return mod


def write_mode(base, filename, mode):
    (base / filename).write_text(json.dumps({"mode": mode}), encoding="utf-8")


def main():
    tmp_root = Path(tempfile.mkdtemp(prefix="update-dns-test-"))
    try:
        mod = load_module(tmp_root)
        state_base = tmp_root / "monitoring"
        for mode, want in (("backup", True), ("mixed", True), ("empty", True),
                           ("primary", False), ("garbage", False)):
            write_mode(state_base, ".failover_count.json", mode)
            check(mod.is_failover_backup() is want,
                  "is_failover_backup: mode=%s → %s" % (mode, want))
            write_mode(state_base, "starkeeper_state.json", mode)
            check(mod.is_starkeeper_backup() is want,
                  "is_starkeeper_backup: mode=%s → %s" % (mode, want))

        old_loader = mod._load_dr_board
        try:
            mod._load_dr_board = lambda: None
            check(mod.derive_mode_from_board("www") is None,
                  "derive_mode_from_board: 模块不可用 → None（fail-closed 依据）")

            class Boom(object):
                def derive_mode(self, target):
                    raise RuntimeError("api down")

            mod._load_dr_board = lambda: Boom()
            check(mod.derive_mode_from_board("starkeeper") is None,
                  "derive_mode_from_board: API 异常 → None（fail-closed 依据）")

            class Fake(object):
                def derive_mode(self, target):
                    return "primary"

            mod._load_dr_board = lambda: Fake()
            check(mod.derive_mode_from_board("www") == "primary",
                  "derive_mode_from_board: 正常推导 primary")
        finally:
            mod._load_dr_board = old_loader
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    print("=" * 60)
    if FAILS:
        print("❌ %d 项失败" % len(FAILS))
        return 1
    print("✅ 全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())

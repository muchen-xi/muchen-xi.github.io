"""
分线路 DNS 更新脚本
用法: python3 monitoring/scripts/update-dns.py [result.csv] [china_result.csv]

读取境外测速和境内测速结果，分别更新阿里云 DNS 的:
  - 境外线路 (oversea): 用境外测速的 Top 3 IP
  - 默认线路 (default): 用境内测速的 Top 3 IP → 国内用户走这条

目标子域: www
(chenxiuniverse.top 根域保持 GH Pages 301 跳转，不动)

环境变量:
  ALI_KEY_ID          — 阿里云 AccessKey ID
  ALI_KEY_SECRET      — 阿里云 AccessKey Secret
  ALI_REGION           — 阿里云区域，默认 cn-hangzhou

变更检测: 新旧 IP 完全一致则跳过更新，节省 API 配额。

RecordId 管理:
  优先从环境变量读取 (RECORD_IDS_WWW_DEFAULT 等，逗号分隔)。
  未设置时自动从 DNS 查询获取。
"""

import contextlib
import csv
import io
import json
import os
import sys
import time
from pathlib import Path
from typing import Optional

from alibabacloud_alidns20150109.client import Client as AlidnsClient
from alibabacloud_alidns20150109 import models as alidns_models
from alibabacloud_tea_openapi import models as open_api_models

DOMAIN = "chenxiuniverse.top"
TOP_N = int(os.environ.get("TOP_N", "5"))  # 每条线路保留 N 个最优 IP（2026-10-25 由 3 提到 5）
TTL = 600

# 需要管理的子域和线路
TARGETS = [
    {"rr": "www", "line": "default", "csv": "china"},      # 国内 → 境内优选
    {"rr": "www", "line": "oversea", "csv": "overseas"},    # 境外 → 境外优选
    {"rr": "pimanager", "line": "default", "csv": "china"},
    {"rr": "pimanager", "line": "oversea", "csv": "overseas"},
    {"rr": "health", "line": "default", "csv": "china"},     # 健康仪表盘
    {"rr": "health", "line": "oversea", "csv": "overseas"},
    {"rr": "history", "line": "default", "csv": "china"},    # 网页进化史
    {"rr": "history", "line": "oversea", "csv": "overseas"},
    {"rr": "starkeeper", "line": "default", "csv": "china"},  # 星钥官网（oversea 保持官方 CNAME 不动）
]

# RecordId 环境变量映射
RECORD_ID_ENV_MAP = {
    ("www", "default"): "RECORD_IDS_WWW_DEFAULT",
    ("www", "oversea"): "RECORD_IDS_WWW_OVERSEA",
    ("pimanager", "default"): "RECORD_IDS_PIMANAGER_DEFAULT",
    ("pimanager", "oversea"): "RECORD_IDS_PIMANAGER_OVERSEA",
    ("health", "default"): "RECORD_IDS_HEALTH_DEFAULT",
    ("health", "oversea"): "RECORD_IDS_HEALTH_OVERSEA",
    ("history", "default"): "RECORD_IDS_HISTORY_DEFAULT",
    ("history", "oversea"): "RECORD_IDS_HISTORY_OVERSEA",
}


# 容灾切换目标（mode=backup 时跳过，避免覆盖容灾 DNS 切换）
# health 跟随 www（同批优选 IP、同切同恢复），同样不得被优选流程覆盖
FAILOVER_TARGETS = {"www", "health", "pimanager"}


def is_failover_backup() -> bool:
    """容灾非 primary 检测：mode 为 backup/mixed/empty 时跳过容灾目标更新。

    2026-12-12 修复：旧实现只认 'backup'，mixed（一条线路已切、另一条未切）会被
    优选流程继续改写，抹掉未完成的切换（契约 §四要求 mixed/empty 保持现状）。
    """
    state_path = Path(__file__).resolve().parent.parent / ".failover_count.json"
    try:
        d = json.loads(state_path.read_text(encoding="utf-8"))
        return d.get("mode") in ("backup", "mixed", "empty")
    except Exception:
        return False


def is_starkeeper_backup() -> bool:
    """星钥非 primary 检测：starkeeper_state.json mode 为 backup/mixed/empty 时跳过更新
    （starkeeper 容灾时 default 线路被切为官方 CNAME，优选流程不得改回 A 记录）。"""
    state_path = Path(__file__).resolve().parent.parent / "starkeeper_state.json"
    try:
        d = json.loads(state_path.read_text(encoding="utf-8"))
        return d.get("mode") in ("backup", "mixed", "empty")
    except Exception:
        return False


# ---------------------------------------------------------------------------
# 权威记录守卫（二级防线，2026-09-11 树莓派观察者上线）
#
# 树莓派观察者会独立执行 DNS 切换，但它无法更新仓库里的 .failover_count.json /
# starkeeper_state.json。只靠文件守卫时，优选流程会在 6 小时内把容灾切换覆盖掉
# （与 2026-06-27 P0 自伤事故同一剧本）。因此文件守卫未命中时，再从阿里云权威
# A 记录推导一次状态（dr_board.derive_mode，见 DR-OBSERVER-CONTRACT.md 第一节）。
# 一切推导失败（模块缺失 / 无凭据 / API 异常）都必须降级为"沿用文件守卫"，
# 绝不能让优选流程整体失败。
# ---------------------------------------------------------------------------

DR_BOARD_TARGET_WWW = "www"
DR_BOARD_TARGET_STARKEEPER = "starkeeper"


def _load_dr_board():
    """加载同目录 dr_board 模块；不可用返回 None，由调用方降级。"""
    # 快路径：脚本目录通常已在 sys.path（python3 monitoring/scripts/update-dns.py）
    try:
        import dr_board  # type: ignore
        return dr_board
    except Exception:
        pass

    # 兜底：按文件路径加载（脚本被其它模块 import / sys.path 不含脚本目录时）
    try:
        import importlib.util
        dr_path = Path(__file__).resolve().parent / "dr_board.py"
        if not dr_path.exists():
            return None
        spec = importlib.util.spec_from_file_location("dr_board", dr_path)
        if spec is None or spec.loader is None:
            return None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    except Exception:
        return None


def _derive_mode(module, target: str) -> Optional[str]:
    """调用 dr_board 推导权威模式。

    优先语义 API derive_mode(target)；兼容 dr_board.py 实际提供的
    cmd_mode(target)（结果打印到 stdout，此处捕获）以及
    derive_www_mode / derive_starkeeper_mode + list_records 组合。
    """
    fn = getattr(module, "derive_mode", None)
    if callable(fn):
        return fn(target)

    cmd = getattr(module, "cmd_mode", None)
    if callable(cmd):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cmd(target)
        if rc != 0:
            raise RuntimeError(f"dr_board cmd_mode({target}) 退出码 {rc}")
        lines = [ln.strip() for ln in buf.getvalue().splitlines() if ln.strip()]
        return lines[-1] if lines else None

    if target == "www":
        fn = getattr(module, "derive_www_mode", None)
        if callable(fn):
            return fn(module.list_records("www", "A"))
    else:
        fn = getattr(module, "derive_starkeeper_mode", None)
        if callable(fn):
            return fn(module.list_records("starkeeper"))
    raise AttributeError("dr_board 未提供 derive_mode / cmd_mode / derive_*_mode")


def derive_mode_from_board(target: str) -> Optional[str]:
    """从权威 A 记录推导目标状态（dr_board）。

    返回 primary / backup / mixed / empty；模块缺失、无凭据或 API 失败
    一律返回 None（降级为"只用现有文件守卫"，绝不影响优选流程）。
    """
    module = _load_dr_board()
    if module is None:
        return None
    try:
        mode = _derive_mode(module, target)
    except (Exception, SystemExit) as e:
        print(f"⚠ 权威记录推导失败 ({target}): {e} — 沿用文件守卫", file=sys.stderr)
        return None
    if not isinstance(mode, str):
        return None
    return mode.strip().lower() or None


def read_ips(csv_path: str, top_n: int = TOP_N) -> list[str]:
    """读取 CloudflareST 格式 CSV，返回前 N 个 IP"""
    ips = []
    try:
        with open(csv_path, newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                ip = row.get("IP地址") or row.get("IP 地址") or row.get("IP")
                if ip:
                    ips.append(ip)
    except FileNotFoundError:
        print(f"⚠ {csv_path} 不存在，跳过")
    return ips[:top_n]


def get_record_ids_from_env(rr: str, line: str) -> list[str] | None:
    """从环境变量获取预配置的 RecordId 列表"""
    env_key = RECORD_ID_ENV_MAP.get((rr, line))
    if not env_key:
        return None
    val = os.environ.get(env_key, "").strip()
    if val:
        return [v.strip() for v in val.split(",") if v.strip()]
    return None


def get_record_ids_from_api(client: AlidnsClient, rr: str, line: str) -> list[str]:
    """从阿里云 API 查询现有 A 记录的 RecordId"""
    req = alidns_models.DescribeDomainRecordsRequest(
        domain_name=DOMAIN,
        rrkey_word=rr,
        type_key_word="A",
        line=line,
    )
    resp = client.describe_domain_records(req)
    records = [
        r for r in resp.body.domain_records.record
        if r.rr == rr and r.type == "A" and r.line == line
    ]
    return [r.record_id for r in records]


def get_current_ips(client: AlidnsClient, rr: str, line: str) -> list[str]:
    """获取当前 DNS 记录的 IP 列表"""
    req = alidns_models.DescribeDomainRecordsRequest(
        domain_name=DOMAIN,
        rrkey_word=rr,
        type_key_word="A",
        line=line,
    )
    resp = client.describe_domain_records(req)
    records = [
        r for r in resp.body.domain_records.record
        if r.rr == rr and r.type == "A" and r.line == line
    ]
    return sorted([r.value for r in records])


def set_ips(
    client: AlidnsClient,
    rr: str,
    line: str,
    new_ips: list[str],
    dry_run: bool = False,
) -> bool:
    """
    更新某个子域+线路的 A 记录为新 IP 列表。
    返回 True 表示有变更，False 表示跳过。

    策略:
      1. 查询现有记录（优先环境变量 RecordId，否则 API 查询）
      2. 比较新旧 IP，一致则跳过
      3. 不够就新增，多了就删除，已有的逐个更新
    """
    # 获取现有 RecordId（优先环境变量，否则 API 查询）
    raw_record_ids = get_record_ids_from_env(rr, line)
    if raw_record_ids is None:
        raw_record_ids = get_record_ids_from_api(client, rr, line)

    # 验证 RecordId 有效性，过滤掉已删除的记录
    record_ids = []
    current_ips = []
    for rid in raw_record_ids:
        try:
            req = alidns_models.DescribeDomainRecordInfoRequest(record_id=rid)
            resp = client.describe_domain_record_info(req)
            record_ids.append(rid)
            current_ips.append(resp.body.value)
        except Exception:
            # 记录可能已被删除，跳过
            print(f"  ⚠ RecordId {rid} 已失效，跳过")

    # 变更检测
    if sorted(new_ips) == sorted(current_ips):
        print(f"  {rr}.{DOMAIN} ({line}): IP 未变，跳过")
        return False

    if dry_run:
        print(f"  [DRY RUN] {rr}.{DOMAIN} ({line}): {current_ips} → {new_ips}")
        return True

    # 值保留收敛（2026-12-12）：已在位的 IP 不动，空闲槽位 Update/Add，最后删多余。
    # 位置式 Update 会把两条记录改成同一 IP → 真实 API 报 DomainRecordDuplicate，
    # 整轮 DNS 更新中断（与 starkeeper_dns.converge 同款修复）。
    missing = list(dict.fromkeys(new_ips))
    spare = []
    for rid, cur in zip(record_ids, current_ips):
        if cur in missing:
            missing.remove(cur)      # 该值已在位，保留不动
        else:
            spare.append((rid, cur))
    for i, ip in enumerate(missing):
        if i < len(spare):
            rid, old = spare[i]
            req = alidns_models.UpdateDomainRecordRequest(
                record_id=rid, rr=rr, type="A", value=ip, line=line, ttl=TTL)
            client.update_domain_record(req)
            print(f"  更新: {old} → {ip}")
        else:
            req = alidns_models.AddDomainRecordRequest(
                domain_name=DOMAIN, rr=rr, type="A", value=ip, line=line, ttl=TTL)
            try:
                client.add_domain_record(req)
                print(f"  新增: {ip}")
            except Exception as e:
                if "DomainRecordDuplicate" in str(e):
                    print(f"  跳过: {ip}（已存在）")
                else:
                    raise

    # 删除多余的旧记录（此前的 Update/Add 已全部成功，线路始终有可用记录）
    for rid, old in spare[len(missing):]:
        try:
            req = alidns_models.DeleteDomainRecordRequest(record_id=rid)
            client.delete_domain_record(req)
            print(f"  删除多余: {old}")
        except Exception as e:
            print(f"  删除多余 {old} 失败: {e}")

    return True


def main():
    overseas_csv = sys.argv[1] if len(sys.argv) > 1 else "result.csv"
    china_csv = sys.argv[2] if len(sys.argv) > 2 else "china_result.csv"
    dry_run = "--dry-run" in sys.argv
    # 机房主节点在线时（_ip-opt-ecs 新鲜），default(境内) 线路归它管，
    # 本流水线只维护 oversea 线路 —— 服务降级但不缺位（cf-ip-optimize.yml 里判定）
    skip_china = os.environ.get("SKIP_CHINA_LINE", "0").strip() in ("1", "true", "yes")

    # 读取 IP
    overseas_ips = read_ips(overseas_csv)
    china_ips = read_ips(china_csv)

    if not overseas_ips and not china_ips:
        print("❌ 无可用 IP，不更新 DNS")
        return

    print(f"境外优选 IP ({len(overseas_ips)}): {overseas_ips}")
    print(f"境内优选 IP ({len(china_ips)}): {china_ips}")

    # 容灾备份模式保护：跳过容灾目标，避免 IP 优选把 DNS 切回主站破坏容灾。
    # 两级守卫：一级 = 仓库文件（快路径）；二级 = 权威 A 记录推导
    # （树莓派独立切换时仓库文件不会更新，必须靠权威记录兜住）。
    backup_mode = is_failover_backup()
    derivation_failed = False
    if backup_mode:
        print("⚠ 检测到容灾非主站状态 (mode=backup/mixed/empty) — 跳过 www/health/pimanager 更新，避免破坏容灾切换")
    else:
        dr_mode = derive_mode_from_board(DR_BOARD_TARGET_WWW)
        if dr_mode is None:
            # fail-closed：权威推导失败（API 抖动/凭据）时本轮不写 DNS，
            # 宁可少优化一轮，也不能覆盖可能正在进行的容灾切换。
            backup_mode = True
            derivation_failed = True
            print("⚠ 权威状态推导失败 — 本轮冻结 www/health/pimanager 写入（fail-closed）")
        elif dr_mode != "primary":
            backup_mode = True
            print(f"⚠ 权威记录显示主站处于 {dr_mode} 状态 — 跳过 www/health/pimanager 更新，避免破坏容灾切换")
        else:
            print("🔎 权威记录显示 www 模式为 primary，继续优选更新")

    starkeeper_backup = is_starkeeper_backup()
    if starkeeper_backup:
        print("⚠ 星钥官网容灾非主站状态 (starkeeper_state.json) — 跳过 starkeeper 更新")
    else:
        dr_mode = derive_mode_from_board(DR_BOARD_TARGET_STARKEEPER)
        if dr_mode is None:
            starkeeper_backup = True
            derivation_failed = True
            print("⚠ 星钥权威状态推导失败 — 本轮冻结 starkeeper 写入（fail-closed）")
        elif dr_mode != "primary":
            starkeeper_backup = True
            print(f"⚠ 权威记录显示星钥官网处于 {dr_mode} 状态 — 跳过 starkeeper 更新")
        else:
            print("🔎 权威记录显示 starkeeper 模式为 primary，继续优选更新")

    if dry_run:
        print("⚠ DRY RUN 模式 — 不会实际修改 DNS\n")

    # 检查必需的环境变量
    key_id = os.environ.get("ALI_KEY_ID")
    key_secret = os.environ.get("ALI_KEY_SECRET")
    if not key_id or not key_secret:
        print("❌ 缺少 ALI_KEY_ID 或 ALI_KEY_SECRET 环境变量", file=sys.stderr)
        print("  请在 GitHub Secrets 或环境中设置这两个变量", file=sys.stderr)
        sys.exit(1)

    # 连接阿里云 DNS
    region = os.environ.get("ALI_REGION", "cn-hangzhou")
    client = AlidnsClient(open_api_models.Config(
        access_key_id=key_id,
        access_key_secret=key_secret,
        region_id=region,
    ))
    client._endpoint = f"alidns.{region}.aliyuncs.com"

    # 先确定哪些子域今天有 default 线路数据（避免仅更新 oversea 而无 default 兜底）
    default_ok = set()
    for target in TARGETS:
        if target["line"] == "default":
            ips = china_ips if target["csv"] == "china" else overseas_ips
            if ips:
                default_ok.add(target["rr"])

    # 逐个子域+线路更新
    changed = False
    for target in TARGETS:
        rr = target["rr"]
        line = target["line"]
        csv_source = target["csv"]

        if backup_mode and rr in FAILOVER_TARGETS:
            print(f"⚠ {rr}.{DOMAIN} ({line}): 容灾备份模式，跳过（保护容灾切换）")
            continue
        if rr == "starkeeper" and starkeeper_backup:
            print(f"⚠ {rr}.{DOMAIN} ({line}): 星钥容灾备份模式，跳过")
            continue
        if skip_china and line == "default":
            print(f"⚠ {rr}.{DOMAIN} (default): 机房主节点在线，境内线路归机房维护，本流水线跳过")
            continue

        ips = china_ips if csv_source == "china" else overseas_ips
        if not ips:
            print(f"⚠ {rr}.{DOMAIN} ({line}): 无对应 IP，跳过")
            continue
        if rr == "starkeeper":
            # 与 starkeeper_dns.py 的 KEEP_N=2 保持一致：两套子系统写同一组记录时
            # 数量语义必须相同，否则每轮互相裁剪/补建。
            ips = ips[:2]
        if line == "oversea" and rr not in default_ok:
            print(f"⚠ {rr}.{DOMAIN} ({line}): 今天无 {rr} 的 default 线路数据，跳过 oversea 更新（避免仅剩 oversea 无兜底记录）")
            continue

        print(f"\n{rr}.{DOMAIN} ({line}):")
        if set_ips(client, rr, line, ips, dry_run):
            changed = True

    if not changed:
        if derivation_failed:
            print("\n⚠ 权威状态推导失败：本轮按 fail-closed 冻结，未写入任何 DNS（不是『已是最新』）")
        else:
            print("\n✅ 所有记录均为最新，无需更新")
    elif not dry_run:
        print(f"\n✅ DNS 更新完成 @ {time.strftime('%Y-%m-%d %H:%M:%S')}")

    # 输出 JSON 摘要（写入 GitHub Step Summary 或 stdout）
    summary = {
        "domain": DOMAIN,
        "overseas_ips": overseas_ips,
        "china_ips": china_ips,
        "changed": changed,
        "dry_run": dry_run,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    summary_json = json.dumps(summary, ensure_ascii=False)
    # GitHub Actions: 写入 $GITHUB_STEP_SUMMARY
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        try:
            with open(step_summary, "a", encoding="utf-8") as f:
                f.write(f"## DNS 更新摘要\n\n```json\n{summary_json}\n```\n")
        except OSError:
            pass
    # 也输出到 stdout 供手动运行时查看
    print(f"\n📋 {summary_json}")


if __name__ == "__main__":
    main()

"""
DNS 容灾切换脚本 — A 记录架构版

用法:
  python3 failover-dns.py backup      切换 www default A → Vercel IPs (备站)
  python3 failover-dns.py restore     恢复 www default A → CF 优选 IPs (主站)
  python3 failover-dns.py status      查看当前 DNS 状态
  python3 failover-dns.py backup --pimanager --dry-run

环境变量:
  ALI_KEY_ID          — 阿里云 AccessKey ID
  ALI_KEY_SECRET      — 阿里云 AccessKey Secret
  ALI_REGION           — 阿里云区域，默认 cn-hangzhou

DNS 架构 (post CF Pages 迁移):
  - www       → A records (default: CF优选IP ×N, oversea: CF优选IP ×N)
  - health    → A records (同 www 结构；跟随 www 切换/恢复，主站故障时面板仍可用)
  - pimanager → A records (同 split-line 结构)
  - @ (root)  → A records (GH Pages IPs, 不变)

容灾策略:
  - PRIMARY (正常):  www/health default+oversea A → CF优选IPs → CF Pages
  - BACKUP (容灾):   www/health default+oversea A → Vercel anycast IP → Vercel 备用站
  - health 为 www 的从属目标（2026-10-04 加入）：不写状态文件、不进幂等守卫
    （防脏状态阻塞 www 切换）；restore 直接复用 www 同线路已验证 IP（零 split state）
  - root @ 记录不变
  - pimanager 可选容灾 (--pimanager)，仍切 GH Pages IP（Vercel 未绑定 pimanager 域名）

状态文件:
  .failover_state.json  保存 backup 前的原始 A 记录 IP，restore 时读取。
  如果文件丢失，restore 使用内置 fallback CF IPs。
  2026-08-15 演练修复：backup 时若状态文件已存在且有效则保留旧快照
  （记录的是主站健康时的 IP），避免把"被攻击/黑洞"的当前记录存为恢复目标；
  restore 前对 www 目标 IP 做健康校验，不可达的跳过/兜底，防止恢复回坏 IP。

会签板（2026-09-11 树莓派观察者上线）:
  每次 backup/restore 完成后 best-effort 写 _dr-snap（dr_board.set，契约 v1 第二节），
  保留既有主站 IP 数组、只更新 ts/who/dir；状态文件缺失时 restore 会先读 _dr-snap
  再退回内置 fallback。会签板任何读写失败只打 ⚠ 日志，绝不影响切换与退出码。
"""

import contextlib
import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

from alibabacloud_alidns20150109.client import Client as AlidnsClient
from alibabacloud_alidns20150109 import models as alidns_models
from alibabacloud_tea_openapi import models as open_api_models

DOMAIN = "chenxiuniverse.top"
TTL = 600

# GitHub Pages 已知 IP 段 (Fastly CDN) — 现仅用于 pimanager 目标与旧状态识别
GH_PAGES_IPS = [
    "185.199.108.153",
    "185.199.109.153",
    "185.199.110.153",
    "185.199.111.153",
]

# Vercel 备用站 anycast IP（第三方 DNS 下 A 记录指向此 IP）
VERCEL_IPS = [
    "76.76.21.21",
]

# 容灾目标：www 切到 Vercel；pimanager 仍切 GH Pages（Vercel 项目未绑定 pimanager 域）
BACKUP_IPS = VERCEL_IPS

# 如果状态文件丢失，restore 时用这些已知可用的 CF IP 兜底
FALLBACK_CF_IPS = [
    "104.26.8.55",
    "104.26.9.55",
    "172.67.70.227",
]

# 状态文件路径（项目根目录）
STATE_FILE = Path(__file__).resolve().parent.parent / ".failover_state.json"

# 需要容灾的子域和线路
#   - www 两条线路都切备（Vercel）
#   - health 跟随 www：同项目同批优选 IP，同线路一起切/恢复，不独立判定
#   - pimanager 仅 default（GH Pages IP），仅 --pimanager 时纳入
# ⚠ 顺序即依赖：health 必须排在 www 之后（restore 复用 www 已验证的 IP）
WWW_TARGETS = [
    {"rr": "www", "line": "default"},
    {"rr": "www", "line": "oversea"},
]
HEALTH_TARGETS = [
    {"rr": "health", "line": "default"},
    {"rr": "health", "line": "oversea"},
]
DEFAULT_TARGETS = WWW_TARGETS + HEALTH_TARGETS  # 默认 backup/restore 目标集（替代旧 FAILOVER_TARGETS[:2]）
PIMANAGER_TARGETS = [
    {"rr": "pimanager", "line": "default"},
]
FAILOVER_TARGETS = DEFAULT_TARGETS + PIMANAGER_TARGETS


def state_targets(targets: list[dict]) -> list[dict]:
    """过滤出需要读写状态文件/幂等守卫的目标（health 除外）。

    health 跟随 www（恢复目标与校验全部复用 www），不写 .failover_state.json、
    不进幂等守卫：否则一次失败的 restore 留下"health 残留备站"的脏状态后，
    下次真实故障时守卫会直接 exit(1) —— 连 www 都无法切换（自伤面）。
    切换循环仍遍历全部 targets（health 始终收敛到与 www 一致）。
    """
    return [t for t in targets if t["rr"] != "health"]


def state_key(rr: str, line: str) -> str:
    """状态文件里的 key：default 线路用 rr 本身，其他线路加后缀避免同名冲突。"""
    return rr if line == "default" else f"{rr}_{line}"


# ---------------------------------------------------------------------------
# 会签板 _dr-snap 读写（best-effort，契约 v1 第二节）
#
# 谁切换谁写：本脚本每次 backup/restore 后写 _dr-snap，既留恢复目标，也让两侧
# 观察者能据此判断"最近一次切换动作时间"（最小驻留时间）。任何一步失败只打
# ⚠ 日志，绝不阻断 DNS 切换、绝不影响退出码。
# ---------------------------------------------------------------------------

DR_BOARD_SNAP_RECORD = "_dr-snap"
DR_SNAP_MAX_BYTES = 255  # TXT 记录值 ≤255 字节（超长按契约裁剪）


def _load_dr_board():
    """加载同目录 dr_board 模块（importlib 兜底）；不可用返回 None，由调用方降级。"""
    try:
        import dr_board  # type: ignore
        return dr_board
    except Exception:
        pass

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


def _get_record_value(module, record: str) -> Optional[str]:
    """调用 dr_board 读取记录。

    优先语义 API get(record)；兼容 dr_board.py 实际提供的 read_record_value(record)
    与 cmd_get(record)（值打印到 stdout，此处捕获；退出码 3 = 记录不存在）。
    """
    fn = getattr(module, "get", None)
    if callable(fn):
        return fn(record)

    fn = getattr(module, "read_record_value", None)
    if callable(fn):
        return fn(record)

    cmd = getattr(module, "cmd_get", None)
    if callable(cmd):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cmd(record)
        if rc == 3:
            return None  # 记录不存在
        if rc != 0:
            raise RuntimeError(f"dr_board cmd_get({record}) 退出码 {rc}")
        text = buf.getvalue().strip()
        return text or None
    raise AttributeError("dr_board 未提供 get / read_record_value / cmd_get")


def _set_record_value(module, record: str, value: str) -> None:
    """调用 dr_board 写入记录；失败抛异常，由 write_dr_snap 统一降级。

    优先语义 API set(record, value)；兼容 dr_board.py 实际提供的 cmd_set（退出码 0 = 成功）。
    """
    fn = getattr(module, "set", None)
    if callable(fn):
        result = fn(record, value)
        if result is False:
            raise RuntimeError("dr_board.set 返回失败")
        return

    cmd = getattr(module, "cmd_set", None)
    if callable(cmd):
        rc = cmd(record, value)
        if rc != 0:
            raise RuntimeError(f"dr_board cmd_set({record}) 退出码 {rc}")
        return
    raise AttributeError("dr_board 未提供 set / cmd_set")


def _dr_board_get(record: str) -> Optional[str]:
    """读会签板记录原始值（去引号）；模块缺失或读取失败返回 None。"""
    module = _load_dr_board()
    if module is None:
        return None
    try:
        value = _get_record_value(module, record)
    except (Exception, SystemExit) as e:
        print(f"⚠ 会签板读取失败 ({record}): {e}", file=sys.stderr)
        return None
    if value is None:
        return None
    text = str(value).strip()
    # 契约读取容错：值被双引号包裹时剥掉引号
    if len(text) >= 2 and text.startswith('"') and text.endswith('"'):
        text = text[1:-1]
    return text or None


def _dr_board_set(record: str, value: str) -> None:
    """写会签板记录；失败抛异常，由 write_dr_snap 统一降级。"""
    module = _load_dr_board()
    if module is None:
        raise RuntimeError("dr_board 模块不可用（会签板降级）")
    _set_record_value(module, record, value)


def _dr_board_get_checked(record: str):
    """读会签板记录，返回 (value, ok)。ok=False 表示读取失败（区别于记录不存在）。"""
    module = _load_dr_board()
    if module is None:
        return None, False
    try:
        value = _get_record_value(module, record)
    except (Exception, SystemExit) as e:
        print(f"⚠ 会签板读取失败 ({record}): {e}", file=sys.stderr)
        return None, False
    if value is None:
        return None, True
    text = str(value).strip()
    if len(text) >= 2 and text.startswith('"') and text.endswith('"'):
        text = text[1:-1]
    return (text or None), True


def read_dr_snap_detailed():
    """读取并校验 _dr-snap，返回 (snap, ok)。ok=False 表示 API 读取失败。

    2026-12-13：write_dr_snap 必须区分「记录不存在」与「读取失败」——把读取失败
    当空快照会用本次 source_ips 重建，抹掉 starkeeper 等其它目标的恢复目标。
    """
    raw, ok = _dr_board_get_checked(DR_BOARD_SNAP_RECORD)
    if not ok:
        return {}, False
    if not raw:
        return {}, True
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return {}, True
    if not isinstance(data, dict):
        return {}, True
    snap: dict = {}
    for key in ("v", "ts", "who", "dir"):
        if key in data:
            snap[key] = data[key]
    for key in ("www", "www_oversea", "starkeeper"):
        if _valid_ip_list(data.get(key)):
            snap[key] = list(data[key])
    return snap, True


def read_dr_snap() -> dict:
    """读取并校验 _dr-snap；不存在 / 解析失败 / 非对象一律返回 {}（视为无快照）。

    只保留契约字段并校验 IP 数组格式，防止脏数据进入恢复目标。
    """
    return read_dr_snap_detailed()[0]


def _trim_dr_snap(snap: dict) -> dict:
    """按契约裁剪 _dr-snap 至 ≤255 字节。

    2026-11-28 修复顺序：三个数组一起截（各 2 → 各 1），仍超长才最后丢 starkeeper。
    旧顺序“先删 starkeeper”会在 5 IP/线时必然丢掉 starkeeper 恢复目标
    （2026-11-17 事故根因：切换后 starkeeper 无法自动恢复）。
    """
    def _size(d: dict) -> int:
        return len(json.dumps(d, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))

    if _size(snap) <= DR_SNAP_MAX_BYTES:
        return snap
    for keep in (2, 1):
        for key in ("www", "www_oversea", "starkeeper"):
            if isinstance(snap.get(key), list):
                snap[key] = snap[key][:keep]
        if _size(snap) <= DR_SNAP_MAX_BYTES:
            return snap
    snap.pop("starkeeper", None)   # 仅最后兜底才牺牲 starkeeper（保持 JSON 合法）
    return snap


def _valid_ip_list(value) -> bool:
    """判断是否为非空的字符串 IP 数组（用于快照防污染校验）。"""
    return isinstance(value, list) and bool(value) and all(isinstance(x, str) and x for x in value)


def _probe_reachable(host: str, ips: list) -> list:
    """只保留当前实测可达的 IP（快照是恢复目标，绝不能记录切换时的黑洞/被墙 IP）。"""
    out = []
    for ip in ips:
        ip = str(ip).strip()
        if not ip:
            continue
        try:
            r = subprocess.run(
                ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                 "--resolve", f"{host}:443:{ip}", "--connect-timeout", "8", "--max-time", "12",
                 f"https://{host}/"],
                capture_output=True, text=True, timeout=20)
            code = r.stdout.strip()
            if code.isdigit() and 200 <= int(code) < 500:
                out.append(ip)
        except Exception:
            continue
        if len(out) >= 2:
            break
    return out


def write_dr_snap(direction: str, source_ips: Optional[dict] = None) -> bool:
    """best-effort 写 _dr-snap（dir=backup/restore）。

    语义（契约 2.2）：
      - 已存在且有效的快照：保留其 IP 数组（防污染），只更新 ts/who/dir；
      - 缺失的数组用 source_ips（保存状态 / 本次恢复目标里的主站 IP）补齐。
    任何失败只打 ⚠ 并返回 False，绝不抛出、绝不阻断切换。
    """
    try:
        existing, read_ok = read_dr_snap_detailed()
        if not read_ok:
            # 读失败 ≠ 无快照：用残缺数组重建会抹掉其它目标（如 starkeeper）的恢复目标
            print("⚠ 读取旧 _dr-snap 失败，放弃本次写入（避免抹掉其它目标的恢复目标）",
                  file=sys.stderr)
            return False
        snap = {
            "v": 1,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "who": "gh",
            "dir": direction,
        }
        for key in ("www", "www_oversea", "starkeeper"):
            if _valid_ip_list(existing.get(key)):
                snap[key] = list(existing[key])  # 保留既有主站原始 IP（恢复目标）
            elif source_ips and _valid_ip_list(source_ips.get(key)):
                snap[key] = list(source_ips[key])

        snap = _trim_dr_snap(snap)
        payload = json.dumps(snap, ensure_ascii=False, separators=(",", ":"))
        _dr_board_set(DR_BOARD_SNAP_RECORD, payload)
        print(f"📌 _dr-snap 已写入会签板 (dir={direction})")
        return True
    except (Exception, SystemExit) as e:
        print(f"⚠ _dr-snap 写入失败（不影响切换结果与退出码）: {e}", file=sys.stderr)
        return False


# ---------------------------------------------------------------------------
# 阿里云 DNS 客户端
# ---------------------------------------------------------------------------

def get_client() -> AlidnsClient:
    """创建阿里云 DNS 客户端。缺少凭据时立即报错退出。"""
    key_id = os.environ.get("ALI_KEY_ID")
    key_secret = os.environ.get("ALI_KEY_SECRET")

    if not key_id:
        print("❌ 缺少环境变量 ALI_KEY_ID", file=sys.stderr)
        sys.exit(1)
    if not key_secret:
        print("❌ 缺少环境变量 ALI_KEY_SECRET", file=sys.stderr)
        sys.exit(1)

    region = os.environ.get("ALI_REGION", "cn-hangzhou")

    client = AlidnsClient(open_api_models.Config(
        access_key_id=key_id,
        access_key_secret=key_secret,
        region_id=region,
    ))
    client._endpoint = f"alidns.{region}.aliyuncs.com"
    return client


# ---------------------------------------------------------------------------
# DNS 记录查询 / 更新
# ---------------------------------------------------------------------------

def get_records(client: AlidnsClient, rr: str, line: str) -> list[dict]:
    """
    查询指定子域+线路的 A 记录。
    返回 [{"record_id": ..., "value": ..., "rr": ..., "line": ...}, ...]
    """
    req = alidns_models.DescribeDomainRecordsRequest(
        domain_name=DOMAIN,
        rrkey_word=rr,
        type_key_word="A",
        line=line,
    )
    resp = client.describe_domain_records(req)
    # 阿里云 SDK 对无匹配记录/空响应时可能把 domain_records 置为 None，必须空值保护
    records_body = resp.body.domain_records if resp.body else None
    records = [
        {"record_id": r.record_id, "value": r.value, "rr": r.rr, "line": r.line}
        for r in (records_body.record if records_body else [])
        if r.rr == rr and r.type == "A" and r.line == line
    ]
    return records


def get_current_ips(client: AlidnsClient, rr: str, line: str) -> list[str]:
    """获取当前 DNS A 记录的 IP 列表（排序后）。"""
    records = get_records(client, rr, line)
    return sorted(r["value"] for r in records)


def update_to_ips(
    client: AlidnsClient,
    rr: str,
    line: str,
    new_ips: list[str],
    dry_run: bool = False,
) -> bool:
    """
    更新某个子域+线路的 A 记录，使其 IP 列表与 new_ips 一致。

    策略:
      1. API 查询现有记录（自动发现 RecordId）
      2. 新旧 IP 排序后完全一致 → 跳过
      3. 逐个更新已有记录，不够则新增，多余则删除

    返回 True 表示有变更（或 dry-run 时有潜在变更）。
    """
    records = get_records(client, rr, line)
    current_ips = [r["value"] for r in records]
    current_ids = [r["record_id"] for r in records]

    if sorted(new_ips) == sorted(current_ips):
        return False  # 无变更

    if dry_run:
        return True  # 有潜在变更，但不执行

    # 更新已有记录 / 新增（与删除分支一致做异常防护，避免中途崩溃留半切状态）
    aborted = False
    for i, ip in enumerate(new_ips):
        try:
            if i < len(current_ids):
                req = alidns_models.UpdateDomainRecordRequest(
                    record_id=current_ids[i],
                    rr=rr,
                    type="A",
                    value=ip,
                    line=line,
                    ttl=TTL,
                )
                client.update_domain_record(req)
                old = current_ips[i] if i < len(current_ips) else "?"
                print(f"  更新 #{i + 1}: {old} -> {ip}")
            else:
                req = alidns_models.AddDomainRecordRequest(
                    domain_name=DOMAIN,
                    rr=rr,
                    type="A",
                    value=ip,
                    line=line,
                    ttl=TTL,
                )
                client.add_domain_record(req)
                print(f"  新增 #{i + 1}: {ip}")
        except Exception as e:
            print(f"  ⚠ 切换中断: 记录 #{i + 1} 操作失败 ({e}) — DNS 可能处于 MIXED 状态", file=sys.stderr)
            aborted = True
            break  # 停止后续写入，避免进一步半切

    # 删除多余的旧记录（仅在所有更新/新增都成功后才删；中断时删旧记录会把
    # 尚未更新的线路留成「一条陈旧主站 IP」，形成 default/oversea 分裂）
    if not aborted:
        for j in range(len(new_ips), len(current_ids)):
            try:
                req = alidns_models.DeleteDomainRecordRequest(record_id=current_ids[j])
                client.delete_domain_record(req)
                old = current_ips[j] if j < len(current_ips) else "?"
                print(f"  删除多余 #{j + 1}: {old}")
            except Exception as e:
                print(f"  ⚠ 删除 #{j + 1} 失败: {e}", file=sys.stderr)

    if aborted:
        # 2026-11-28 修复：中断必须让调用方失败（此前返回 False 被当成「已是备站」→ 退出 0，
        # 工作流据此写 mode=backup，分裂状态永远无法自动重试）。
        raise RuntimeError(
            "update_to_ips aborted: %s (%s) — DNS 可能处于 MIXED，已停止删除旧记录" % (rr, line))
    return True


# ---------------------------------------------------------------------------
# 状态判断
# ---------------------------------------------------------------------------

def detect_state(ips: list[str]) -> str:
    """根据 IP 列表判断当前是 PRIMARY / BACKUP / MIXED。"""
    ips_set = set(ips)
    backup_set = set(BACKUP_IPS) | set(GH_PAGES_IPS)  # Vercel 或 GH Pages 都属于备站

    if not ips_set:
        return "EMPTY"

    if ips_set & backup_set:
        if ips_set.issubset(backup_set):
            return "BACKUP"
        else:
            return "MIXED"

    return "PRIMARY"


def verify_ips(ips: list[str], host: str) -> list[str]:
    """
    健康校验：--resolve 直连 host:443:IP，HTTP <500 视为可用。
    用于 restore 前过滤不可达/被污染的目标 IP（2026-08-15 演练缺口）。
    """
    ok: list[str] = []
    for ip in ips:
        try:
            code = subprocess.run(
                [
                    "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                    "-A", "chenxiuniverse-monitor/1.0",
                    "--resolve", f"{host}:443:{ip}",
                    "--connect-timeout", "5", "--max-time", "8",
                    f"https://{host}",
                ],
                capture_output=True, text=True, timeout=15,
            ).stdout.strip()
            if code.isdigit() and 200 <= int(code) < 500:
                ok.append(ip)
            else:
                print(f"    ⚠ {ip} 健康校验失败 (HTTP {code or 'N/A'})，跳过")
        except Exception as e:
            print(f"    ⚠ {ip} 校验异常: {e}，跳过")
    return ok


# ---------------------------------------------------------------------------
# 命令实现
# ---------------------------------------------------------------------------

def cmd_status(client: AlidnsClient) -> None:
    """查看当前 DNS 容灾状态。"""
    print(f"{'=' * 60}")
    print(f"DNS 容灾状态  @  {time.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"域名: {DOMAIN}")
    print(f"{'=' * 60}")

    for target in FAILOVER_TARGETS:
        rr = target["rr"]
        line = target["line"]
        records = get_records(client, rr, line)
        ips = sorted(r["value"] for r in records)
        state = detect_state(ips)

        icon = {"PRIMARY": "[PRIMARY]", "BACKUP": "[BACKUP]", "MIXED": "[MIXED]", "EMPTY": "[EMPTY]"}.get(state, "[?]")
        label = f"{rr}.{DOMAIN} ({line})"
        print(f"\n  {label}: {icon} {state}")
        for r in records:
            print(f"    {r['value']}  (RecordId: {r['record_id']})")
        if not records:
            print(f"    (无记录)")

    # 状态文件
    print(f"\n  状态文件: {STATE_FILE} ", end="")
    if STATE_FILE.exists():
        print("(存在)")
        try:
            state_data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            print(f"    保存时间: {state_data.get('timestamp', '?')}")
            for target in FAILOVER_TARGETS:
                rr = target["rr"]
                line = target["line"]
                key = state_key(rr, line)
                saved = state_data.get(key, [])
                if saved:
                    print(f"    保存的 {rr} ({line}): {saved}")
        except Exception as e:
            print(f"    ⚠ 无法解析: {e}")
    else:
        print("(不存在 — restore 时将使用内置 fallback IPs)")

    print()


def cmd_backup(
    client: AlidnsClient,
    dry_run: bool = False,
    include_pimanager: bool = False,
) -> None:
    """切换到备站: www default+oversea A → Vercel 备用站 IP；pimanager → GH Pages IPs。"""
    targets = FAILOVER_TARGETS if include_pimanager else DEFAULT_TARGETS

    # 1. 幂等保护：若目标子域+线路已是备站/混合状态，拒绝覆盖状态文件（否则原始 CF IP 永久丢失）
    #    health 不在守卫内（state_targets 过滤）——它不写状态文件，也不得因自身状态阻塞 www 切换
    for target in state_targets(targets):
        rr = target["rr"]
        line = target["line"]
        current = get_current_ips(client, rr, line)
        st = detect_state(current)
        if st in ("BACKUP", "MIXED"):
            print(f"❌ {rr}.{DOMAIN} ({line}) 已是 {st} 状态，拒绝覆盖状态文件（原始 IP 可能已丢失）。", file=sys.stderr)
            print(f"   如需恢复请先执行 restore，或手动核对 DNS 后再处理。", file=sys.stderr)
            sys.exit(1)

    # 2. 状态文件保护（2026-08-15 演练修复）：
    #    已存在且有效则保留旧快照（记录的是主站健康时的 IP），
    #    避免把"被攻击/黑洞"的当前记录存为恢复目标。
    from datetime import datetime, timezone
    state: dict = {}
    if STATE_FILE.exists():
        try:
            old = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            if isinstance(old, dict) and old.get("www") and old.get("www_oversea"):
                state = old
                print("💾 状态文件已存在且有效 — 保留旧快照（恢复目标不随被攻击的当前记录漂移）")
            else:
                print("⚠ 状态文件缺失关键线路快照，将重新保存当前记录", file=sys.stderr)
        except Exception as e:
            print(f"⚠ 状态文件解析失败 ({e})，将重新保存当前记录", file=sys.stderr)
    if not state:
        state = {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "action": "backup",
        }
        # health 不写状态文件（恢复目标复用 www；见 state_targets 注释）
        for target in state_targets(targets):
            rr = target["rr"]
            line = target["line"]
            # 只保存"切换时实测可达"的主站 IP：当前记录可能就是黑洞/被墙 IP，
            # 直接写进快照会让恢复方回退到坏 IP（契约 §2.2）。
            reachable = _probe_reachable(f"{rr}.{DOMAIN}", get_current_ips(client, rr, line))
            if reachable:
                state[state_key(rr, line)] = reachable
            else:
                print(f"⚠ {rr} ({line}) 当前记录均不可达，快照不写入该线路（保留旧快照/空）",
                      file=sys.stderr)

    if dry_run:
        print(f"💾 [DRY RUN] 将保存状态到 {STATE_FILE}")
        print(f"   {json.dumps(state, indent=2)}")
    else:
        state["timestamp"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        state["action"] = "backup"
        STATE_FILE.write_text(json.dumps(state, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"💾 状态已保存到 {STATE_FILE}")

    # 3. 切换：www 两条线路 -> Vercel 备站；pimanager -> GH Pages
    changed_any = False
    for target in targets:
        rr = target["rr"]
        line = target["line"]
        current_ips = get_current_ips(client, rr, line)

        if rr == "health" and not current_ips:
            # 不凭空为已下线的子域创建记录（与树莓派 dr_agent.execute_backup 行为一致）
            print(f"\n  {rr}.{DOMAIN} ({line}): 无 A 记录，跳过（不凭空建记录）")
            continue

        print(f"\n  {rr}.{DOMAIN} ({line}):")
        print(f"    当前: {current_ips}")
        target_ips = BACKUP_IPS if rr in ("www", "health") else GH_PAGES_IPS
        print(f"    目标: {target_ips}")

        try:
            changed = update_to_ips(client, rr, line, target_ips, dry_run)
        except RuntimeError as e:
            print(f"❌ {e}", file=sys.stderr)
            print("   本轮切换未完成，保持现场；请修复后重新执行 backup 收敛。", file=sys.stderr)
            sys.exit(1)
        if changed:
            changed_any = True
            if dry_run:
                print(f"    [DRY RUN] 将切换 {rr} ({line}) -> {target_ips}")
            else:
                print(f"    OK {rr} ({line}) 已切到备站")
        else:
            print(f"    (已是备站，跳过)")

    if dry_run:
        print(f"\n⚠ DRY RUN 完成 — 未实际修改 DNS")
    else:
        # 切换完成后 best-effort 写 _dr-snap：保留既有主站 IP 数组，只更新 ts/who/dir
        write_dr_snap("backup", state)
        if changed_any:
            print(f"\nOK DNS 已切到备站 (Vercel) @ {time.strftime('%Y-%m-%d %H:%M:%S')}")
        else:
            print(f"\n  无需变更")


def cmd_restore(
    client: AlidnsClient,
    dry_run: bool = False,
    include_pimanager: bool = False,
) -> None:
    """恢复到主站: 将 www default+oversea A 记录恢复为 CF 优选 IPs。"""
    targets = FAILOVER_TARGETS if include_pimanager else DEFAULT_TARGETS

    # 1. 读取状态文件
    saved_state: dict = {}
    if STATE_FILE.exists():
        try:
            saved_state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            print(f"📂 读取状态文件 (保存于 {saved_state.get('timestamp', '?')})")
        except Exception as e:
            print(f"⚠ 状态文件解析失败: {e}，将按 _dr-snap → 内置 fallback 顺序兜底", file=sys.stderr)
    else:
        print(f"⚠ 状态文件不存在 ({STATE_FILE})，将按 _dr-snap → 内置 fallback 顺序兜底", file=sys.stderr)

    # 2. 逐个恢复（降级链：状态文件 → _dr-snap 会签板 → 内置 fallback CF IPs）
    changed_any = False
    snap_state: Optional[dict] = None  # 懒加载：状态文件缺该目标时才读 _dr-snap
    restored_ips: dict = {}            # 本次实际写回的主站 IP，用于补全 _dr-snap
    www_verified: dict = {}            # www 各线路 verify 通过的主站 IP；health 同线路直接复用
    for target in targets:
        rr = target["rr"]
        line = target["line"]
        key = state_key(rr, line)
        current_ips = get_current_ips(client, rr, line)

        if rr == "health":
            # health 跟随 www：只取 www 同线路已验证通过的 IP——不读状态文件/_dr-snap、
            # 不做独立校验。www 恢复失败（verify 全空 continue）时 health 同步跳过、
            # 保持备站，零 split state 风险（没有组件能发现 www/health 分叉）。
            if not current_ips:
                # 不凭空为已下线的子域创建记录（与树莓派 dr_agent.maybe_restore 行为一致）
                print(f"  ⚠ {rr} ({line}): 无 A 记录，跳过（不凭空建记录）")
                continue
            target_ips = www_verified.get(line)
            if target_ips is None:
                print(f"  ⚠ {rr} ({line}): www 尚无已验证的恢复目标，跟随跳过（保持备站）")
                continue
            print(f"  🔗 {rr} ({line}): 跟随 www 恢复目标 -> {target_ips}")
        else:
            # 区分"保存过但为空"(恢复为空，不新增记录) 与"从未保存"(fallback 兜底)
            target_ips = saved_state.get(key) if saved_state else None
            if target_ips is None:
                # 状态文件不存在 / 解析失败 / 缺该目标：先尝试 _dr-snap 会签板
                if snap_state is None:
                    snap_state = read_dr_snap()
                target_ips = snap_state.get(key)
                if target_ips is not None:
                    print(f"  📂 {rr} ({line}): 状态文件无快照，改用 _dr-snap 会签板恢复目标 -> {target_ips}")
            if target_ips is None:
                target_ips = list(FALLBACK_CF_IPS)
                print(f"  ⚠ {rr} ({line}): 无保存的 IP，fallback -> {target_ips}")

            # 健康校验（2026-08-15 演练修复）：状态文件可能被污染/过期，
            # 只写回可达的 IP；全部不可达则用 fallback；仍不可达则保持备站，需人工介入
            if rr == "www":
                print(f"  🔍 校验 {len(target_ips)} 个目标 IP 可达性...")
                verified = verify_ips(target_ips, f"{rr}.{DOMAIN}")
                if not verified:
                    print(f"  ⚠ {rr} ({line}) 保存的目标 IP 全部不可达，尝试 fallback CF IPs")
                    verified = verify_ips(list(FALLBACK_CF_IPS), f"{rr}.{DOMAIN}")
                if not verified:
                    print(f"  ❌ {rr} ({line}): 无可用恢复目标，保持备站不写回，需人工介入", file=sys.stderr)
                    continue
                target_ips = verified
                www_verified[line] = list(verified)

        print(f"\n  {rr}.{DOMAIN} ({line}):")
        print(f"    当前: {current_ips}")
        print(f"    目标: {target_ips}")

        try:
            changed = update_to_ips(client, rr, line, target_ips, dry_run)
        except RuntimeError as e:
            print(f"❌ {e}", file=sys.stderr)
            print("   本轮恢复未完成，保持现场；请修复后重新执行 restore 收敛。", file=sys.stderr)
            sys.exit(1)
        if changed:
            changed_any = True
            restored_ips[key] = list(target_ips)
            if dry_run:
                print(f"    [DRY RUN] 将恢复 {rr} ({line}) -> CF 优选 IPs")
            else:
                print(f"    OK {rr} ({line}) 已恢复到 CF 优选 IPs (主站)")
        else:
            print(f"    (已是主站状态，跳过)")

    if dry_run:
        print(f"\n⚠ DRY RUN 完成 — 未实际修改 DNS")
    elif changed_any:
        # 恢复成功后 best-effort 写 _dr-snap（dir=restore，保留/补全主站 IP 数组）
        write_dr_snap("restore", restored_ips)
        print(f"\nOK DNS 已恢复到主站 (CF Pages) @ {time.strftime('%Y-%m-%d %H:%M:%S')}")
    else:
        print(f"\n  无需变更")


def print_usage() -> None:
    """打印用法并退出。"""
    print(__doc__)
    print("选项:")
    print("  --dry-run      不实际修改 DNS，仅预览")
    print("  --pimanager    同时切换 pimanager 子域（默认仅 www）")
    print()
    print("命令:")
    print("  backup   切换到备站 (www default A -> Vercel IPs)")
    print("  restore  恢复到主站 (www default A -> 保存的 CF 优选 IPs)")
    print("  status   查看当前 DNS 容灾状态")
    sys.exit(1)


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main() -> None:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    flags = [a for a in sys.argv[1:] if a.startswith("--")]

    dry_run = "--dry-run" in flags
    include_pimanager = "--pimanager" in flags

    if not args:
        print_usage()

    action = args[0]
    if action not in ("backup", "restore", "status"):
        print(f"❌ 未知命令: {action}", file=sys.stderr)
        print_usage()

    client = get_client()

    if action == "status":
        cmd_status(client)
    elif action == "backup":
        cmd_backup(client, dry_run=dry_run, include_pimanager=include_pimanager)
    elif action == "restore":
        cmd_restore(client, dry_run=dry_run, include_pimanager=include_pimanager)


if __name__ == "__main__":
    main()

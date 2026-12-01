#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Narwhal Cloud (独角鲸云) Provider Module for Sharizilla-NatNet.
Handles account inspection, VM lifecycle actions, port-forward rules,
market filtering (anti-GFW/anti-CF-relay pitfall detection), three-ISP speedtesting,
Alpine OS auto-matching (Podman / Runman / Incus), and rate-limit-safe sniping.
"""

import json
import os
import random
import sys
import time
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common_env import get_secret, http_request_with_fallback

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

DEFAULT_API_BASE = "https://api.fuckip.me/api/v1"

# 商家说明避坑黑名单关键词 (阻断机/纯落地/套CF机)
RISKY_KEYWORDS = [
    "被墙",
    "tcp阻断",
    "gfw",
    "不能直连",
    "不建议直连",
    "纯落地",
    "仅落地",
    "挂cf",
    "套cf",
    "cf中转",
    "argo",
    "屏蔽tcp22出",
    "已阻断",
]

_PROXY_STATE = {}


def get_headers(api_key: str) -> dict:
    return {
        "Authorization": f"Bearer {api_key}",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }


def api_request(
    path: str,
    method: str = "GET",
    data: dict = None,
    api_key: str = None,
    api_base: str = None,
    timeout: int = 15,
):
    key = api_key or get_secret("NARWHAL_API_KEY")
    if not key:
        return {"error": True, "msg": "缺少 NARWHAL_API_KEY，请在 .env 中配置或使用 deploy-ssh 通用模式"}
    base = api_base or get_secret("NARWHAL_API_BASE") or DEFAULT_API_BASE
    url = f"{base.rstrip('/')}/{path.lstrip('/')}"
    body = json.dumps(data).encode("utf-8") if data is not None else None

    try:
        status, _, resp_headers, raw = http_request_with_fallback(
            url,
            method=method,
            headers=get_headers(key),
            data=body,
            timeout=timeout,
            channel_cache=_PROXY_STATE,
            err_prefix="Narwhal API 请求失败",
        )
    except Exception as e:
        return {"error": True, "msg": str(e)}

    if status >= 400:
        err_body = raw.decode("utf-8", errors="replace")
        try:
            err_json = json.loads(err_body)
            return {"error": True, "http_code": status, "msg": err_json.get("msg", err_body), "detail": err_json}
        except Exception:
            return {"error": True, "http_code": status, "msg": err_body}

    content_type = resp_headers.get("Content-Type", "")
    text = raw.decode("utf-8", errors="replace")
    if "application/json" in content_type:
        return json.loads(text)
    try:
        return json.loads(text)
    except Exception:
        return text


def format_bytes(bytes_num) -> str:
    if bytes_num is None:
        return "N/A"
    val = float(bytes_num)
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if val < 1024.0:
            return f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{val:.2f} PB"


def format_timestamp(ts) -> str:
    if not ts:
        return "N/A"
    try:
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return str(ts)


def cmd_profile(args):
    res = api_request("/user/me", api_key=args.api_key)
    if isinstance(res, dict) and res.get("code") == 0:
        d = res["data"]
        print("=" * 48)
        print(" Narwhal Cloud (独角鲸云) - 账户概要")
        print("=" * 48)
        print(f" 用户邮箱:     {d.get('email')}")
        print(f" 用户 ID:      {d.get('id')}")
        print(f" 角色类型:     {d.get('role')}")
        print(f" 可用余额:     ${d.get('available_balance', 0):.2f} USD")
        totp_ok = bool(d.get("two_factor_enabled") or d.get("has_totp"))
        print(f" 双因素验证:   {'🟢 已开启 (TOTP/2FA)' if totp_ok else '⚠️ 未开启 (建议在网页端开启 TOTP 2FA)'}")
        print(f" 注册时间:     {format_timestamp(d.get('created_at'))}")
        print("=" * 48)
    else:
        print("查询失败:", res)


def cmd_vms(args):
    res = api_request("/vms", api_key=args.api_key)
    if isinstance(res, dict) and res.get("code") == 0:
        vms = res.get("data", {}).get("vms", [])
        total = res.get("data", {}).get("total", len(vms))
        print(f"当前共有 {total} 台独角鲸云实例:\n")
        for i, vm in enumerate(vms, start=1):
            status = vm.get("status", "unknown").upper()
            status_symbol = "🟢" if status == "RUNNING" else ("🔴" if status == "ERROR" else "⚪")
            print(f"[{i}] {status_symbol} {vm.get('machine_name', '未命名')} (ID: {vm.get('id')})")
            print(f"    状态: {status} | 地区: {vm.get('machine_region')} | 镜像: {vm.get('os_name')}")
            print(f"    内网IP: {vm.get('ip')} | 公网入口IPv4: {vm.get('machine_entry_host')}")
            print(
                f"    配置: {vm.get('cpu')} Core / {vm.get('ram_mb')} MB RAM / {vm.get('disk_gb')} GB 硬盘 / {vm.get('bandwidth_mbps')} Mbps"
            )
            traffic_in = format_bytes(vm.get("traffic_in_bytes", 0))
            traffic_out = format_bytes(vm.get("traffic_out_bytes", 0))
            limit_gb = vm.get("monthly_traffic_gb", 0)
            print(f"    本月流量: 入 {traffic_in} / 出 {traffic_out} (限制: {limit_gb if limit_gb > 0 else '不限'} GB)")
            print(f"    到期时间: {format_timestamp(vm.get('expires_at'))} (自动续费: {'开' if vm.get('auto_renew') else '关'})")
            print("-" * 52)
    else:
        print("获取实例列表失败:", res)


def cmd_vm_detail(args):
    res = api_request(f"/vms/{args.vm_id}", api_key=args.api_key)
    if isinstance(res, dict) and res.get("code") == 0:
        print(json.dumps(res["data"], indent=2, ensure_ascii=False))
    else:
        print("获取实例详情失败:", res)


def cmd_vm_action(args):
    action = args.action.lower()
    mapping = {
        "start": f"/vms/{args.vm_id}/start",
        "stop": f"/vms/{args.vm_id}/stop",
        "restart": f"/vms/{args.vm_id}/restart",
        "reset-pw": f"/vms/{args.vm_id}/reset-password",
        "renew": f"/vms/{args.vm_id}/renew",
    }
    path = mapping.get(action)
    if not path:
        print(f"不支持的操作: {action}")
        return
    res = api_request(path, method="POST", api_key=args.api_key, timeout=35)
    print(f"执行 [{action}] 操作结果:")
    print(json.dumps(res, indent=2, ensure_ascii=False))


def cmd_auto_renew(args):
    enabled = args.enable.lower() in ("true", "1", "yes", "on")
    res = api_request(f"/vms/{args.vm_id}/auto-renew", method="PATCH", data={"auto_renew": enabled}, api_key=args.api_key)
    print(f"设置自动续费为 {enabled}:", json.dumps(res, indent=2, ensure_ascii=False))


def cmd_port_forwards(args):
    res = api_request(f"/vms/{args.vm_id}/port-forwards", api_key=args.api_key)
    if isinstance(res, dict) and res.get("code") == 0:
        rules = res.get("data", [])
        print(f"实例 {args.vm_id} 当前端口转发规则 (共 {len(rules)} 条):")
        for r in rules:
            print(
                f"  - 协议: {r.get('protocol')} | 宿主机端口: {r.get('host_port')} -> 容器内端口: {r.get('guest_port')} ({r.get('description', '')})"
            )
    else:
        print("查询端口转发失败:", res)


def cmd_add_port_forward(args):
    data = {
        "protocol": args.protocol.lower(),
        "host_port": int(args.host_port),
        "guest_port": int(args.guest_port),
        "description": args.description or "",
    }
    res = api_request(f"/vms/{args.vm_id}/port-forwards", method="POST", data=data, api_key=args.api_key)
    print("添加端口转发规则结果:", json.dumps(res, indent=2, ensure_ascii=False))


def cmd_del_port_forward(args):
    path = f"/vms/{args.vm_id}/port-forwards/{args.protocol.lower()}/{args.host_port}"
    res = api_request(path, method="DELETE", api_key=args.api_key)
    print("删除端口转发规则结果:", json.dumps(res, indent=2, ensure_ascii=False))


def _pick_os_id_from_plan(plan: dict, explicit_os_id: str = None) -> str:
    if explicit_os_id:
        return explicit_os_id
    supported = (plan or {}).get("supported_os") or []
    for item in supported:
        if isinstance(item, dict):
            oid = str(item.get("id") or "")
            oname = str(item.get("name") or "")
            if "alpine" in oid.lower() or "alpine" in oname.lower():
                return oid
        elif isinstance(item, str) and "alpine" in item.lower():
            return item
    if supported:
        first = supported[0]
        if isinstance(first, dict) and first.get("id"):
            return str(first["id"])
        if isinstance(first, str):
            return first
    vm_type = str((plan or {}).get("machine_vm_type") or "").lower()
    if vm_type == "podman":
        return "docker.io/narwhalcloud/alpine:podman"
    return "alpine"


def _resolve_plan_os_id(plan_id: str, explicit_os_id: str = None, api_key: str = None) -> str:
    if explicit_os_id:
        return explicit_os_id
    res = api_request("/plans", api_key=api_key)
    if isinstance(res, dict) and res.get("code") == 0:
        for p in res.get("data", {}).get("plans", []):
            if p.get("id") == plan_id:
                return _pick_os_id_from_plan(p)
    return "docker.io/narwhalcloud/alpine:podman"


def cmd_market(args):
    res = api_request("/plans", api_key=args.api_key)
    if not isinstance(res, dict) or res.get("code") != 0:
        print("获取市场方案失败:", res)
        return

    plans = res.get("data", {}).get("plans", [])
    filtered = []
    for p in plans:
        is_ram_insuff = bool(p.get("ram_insufficient"))
        if args.in_stock and (p.get("sold_out") or p.get("remaining", 0) <= 0 or is_ram_insuff):
            continue
        price = p.get("price_monthly", 999)
        if args.max_price is not None and price > args.max_price:
            continue
        region = (p.get("machine_region") or "").upper()
        if args.region and region != args.region.upper():
            continue

        desc = ((p.get("machine_description") or "") + " " + (p.get("description") or "")).lower()
        is_risky = any(k in desc for k in RISKY_KEYWORDS)
        if args.safe_only and is_risky:
            continue

        p["_is_risky"] = is_risky
        p["_is_ram_insuff"] = is_ram_insuff
        filtered.append(p)

    filtered.sort(key=lambda x: (x.get("price_monthly", 999), -x.get("monthly_traffic_gb", 0)))
    mode_str = "仅看有货" if args.in_stock else "含售罄全部方案"
    print(f"共筛选出 {len(filtered)} 款方案 [{mode_str}] (平台总方案: {len(plans)} 款):\n")
    for i, p in enumerate(filtered[: args.limit], start=1):
        if p.get("_is_ram_insuff"):
            stock_status = "🟠 宿主机内存不足 (ram_insufficient)"
        elif not p.get("sold_out") and p.get("remaining", 0) > 0:
            stock_status = f"🟢 剩余 {p.get('remaining')} 个"
        else:
            stock_status = "🔴 售罄 (可传方案ID给 snipe 蹲守)"
        warning = " ⚠️ [避坑提示: 描述提及被墙/纯落地/套CF，仅适合做海外中转落地]" if p.get("_is_risky") else ""
        vm_type = p.get("machine_vm_type") or "unknown"
        rec_os = _pick_os_id_from_plan(p)
        print(f"[{i}] [{p.get('machine_region')}] {p.get('machine_name')} - {p.get('name')}{warning}")
        print(f"    方案 ID:   {p.get('id')}")
        print(f"    母鸡 ID:   {p.get('machine_id')} (商家: {p.get('owner_name')} | 架构: {vm_type} | 推荐镜像: {rec_os})")
        print(f"    价格/库存: ${p.get('price_monthly')}/月 | {stock_status}")
        print(f"    规格参数:  {p.get('cpu')} Core / {p.get('ram_mb')} MB RAM / {p.get('disk_gb')} GB 硬盘 / {p.get('bandwidth_mbps')} Mbps")
        print(f"    月流量:    {p.get('monthly_traffic_gb')} GB")
        if p.get("machine_description"):
            short_desc = p.get("machine_description").replace("\n", " ")[:90]
            print(f"    商家说明:  {short_desc}...")
        print("-" * 55)


def cmd_test_speed(args):
    payload = {"country_codes": [], "nodes": ["cn-mobile", "cn-telecom", "cn-unicom", "hk"]}
    print(f"正在对母鸡 {args.machine_id} 发起中国三网实时测速...")
    res = api_request(f"/machines/{args.machine_id}/test-speed", method="POST", data=payload, api_key=args.api_key)
    if isinstance(res, dict) and res.get("code") == 0:
        data = res.get("data", [])
        print("=" * 48)
        print(" 中国三网与重点节点实时测速报告")
        print("=" * 48)
        for s in data:
            node = s.get("node_id")
            city = s.get("probe_city", "")
            network = s.get("probe_network", "")
            rtt_raw = s.get("avg_rtt")
            loss_raw = s.get("packet_loss")
            loss_val = float(loss_raw) if loss_raw is not None else 0.0
            rtt_val = float(rtt_raw) if rtt_raw is not None else 999.0
            loss_str = f" [丢包 {loss_val:g}%]" if loss_val > 0 else " [零丢包]"
            status_dot = (
                "🟢"
                if rtt_raw is not None and rtt_val < 100 and loss_val == 0
                else ("🟡" if rtt_raw is not None and rtt_val < 200 else "🔴")
            )
            print(f"{status_dot} {node:<10} | {rtt_val:.1f}ms {loss_str:<12} | {city} ({network})")
        print("=" * 48)
    else:
        print("测速失败:", res)


def cmd_buy(args):
    resolved_os = _resolve_plan_os_id(args.plan_id, args.os_id, api_key=args.api_key)
    payload = {
        "plan_id": args.plan_id,
        "os_id": resolved_os,
        "os_image": resolved_os,
        "auto_renew": not args.no_auto_renew,
    }
    print(f"正在下单方案: {args.plan_id} (自动匹配镜像: {resolved_os})...")
    res = api_request("/vms", method="POST", data=payload, api_key=args.api_key)
    if isinstance(res, dict) and res.get("code") == 0:
        vm_id = res.get("data", {}).get("vm_id") or res.get("data", {}).get("id")
        print(f"🎉 购买成功！新实例 UUID: {vm_id}")
        print("下一步可执行一键节点部署:")
        print(f"  python natnet.py deploy-vpn {vm_id} --label \"🇯🇵 日本\"")
    else:
        print("购买失败:", res.get("msg", res) if isinstance(res, dict) else res)


def cmd_snipe(args):
    print("=" * 55)
    print("🛡️ 独角鲸云防封蹲守捡漏器已启动")
    print(f"  监控目标方案: {args.plan_id}")
    print(f"  镜像策略:     {args.os_id or '自动按目标架构匹配 Alpine'}")
    print("  安全策略:     只读查询 + 15~25秒随机延迟 + 429自动熔断保护")
    print("=" * 55)

    count = 0
    buy_fail_streak = 0
    while True:
        count += 1
        res = api_request("/plans", api_key=args.api_key)
        if isinstance(res, dict) and res.get("http_code") == 429:
            print(f"[{datetime.now().strftime('%H:%M:%S')}] ⚠️ 触发频率控制 (429)，强制休眠 300 秒...")
            time.sleep(300)
            continue
        if not isinstance(res, dict) or res.get("code") != 0:
            print(f"[{datetime.now().strftime('%H:%M:%S')}] 查询异常，稍后重试...")
            time.sleep(20)
            continue

        target = next((p for p in res.get("data", {}).get("plans", []) if p.get("id") == args.plan_id), None)
        if not target:
            print(f"未找到目标方案 {args.plan_id}")
            time.sleep(30)
            continue

        remaining = target.get("remaining", 0)
        sold_out = target.get("sold_out", True)
        ram_insuff = bool(target.get("ram_insufficient"))

        if not sold_out and remaining > 0 and not ram_insuff:
            resolved_os = _pick_os_id_from_plan(target, args.os_id)
            print(f"[{datetime.now().strftime('%H:%M:%S')}] 🎉 发现库存放量 ({remaining} 个)！立即下单...")
            buy_payload = {
                "plan_id": args.plan_id,
                "os_id": resolved_os,
                "os_image": resolved_os,
                "auto_renew": not getattr(args, "no_auto_renew", False),
            }
            buy_res = api_request("/vms", method="POST", data=buy_payload, api_key=args.api_key)
            if isinstance(buy_res, dict) and buy_res.get("http_code") == 429:
                print(f"[{datetime.now().strftime('%H:%M:%S')}] ⚠️ 下单触发 429 限频，休眠 300 秒...")
                time.sleep(300)
                continue
            if isinstance(buy_res, dict) and buy_res.get("code") == 0:
                vm_id = buy_res.get("data", {}).get("vm_id") or buy_res.get("data", {}).get("id")
                print(f"✅ 抢购成功！新实例 UUID: {vm_id}")
                return
            buy_msg = str(buy_res.get("msg") if isinstance(buy_res, dict) else buy_res)
            buy_http = buy_res.get("http_code") if isinstance(buy_res, dict) else None
            fatal_keywords = ("balance", "余额", "insufficient", "unauthorized", "forbidden", "invalid os", "os_id", "banned")
            if buy_http in (401, 402, 403) or any(k in buy_msg.lower() for k in fatal_keywords):
                print(f"[{datetime.now().strftime('%H:%M:%S')}] ❌ 遇到不可重试错误 ({buy_msg})，已安全中止蹲守！")
                return
            buy_fail_streak += 1
            if buy_fail_streak >= 5:
                print(f"[{datetime.now().strftime('%H:%M:%S')}] ⚠️ 连续下单失败达到 5 次上限，自动退出防风控。")
                return
        else:
            buy_fail_streak = 0
            if count % 10 == 1:
                reason = "宿主机内存不足" if ram_insuff else "暂无库存"
                print(f"[{datetime.now().strftime('%H:%M:%S')}] 第 {count} 次巡检: {reason} (待命中)...")

        time.sleep(random.uniform(15.0, 25.0))

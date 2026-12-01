#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Sharizilla-NatNet Unified CLI (`natnet.py`)
Ultra-lightweight NAT Container Mesh & Cloudflare Edge Private Subscription Gateway.

Quick Start:
  1. Manual One-Shot Pipeline : Copy `.env.example` -> `.env` & `bootstrap.example.yaml` -> `bootstrap.yaml`,
                                then run `python natnet.py bootstrap`
  2. Interactive Step-by-Step : `python natnet.py init` -> `deploy-vpn` / `deploy-ssh` -> `chain`
  3. AI Agent Autopilot       : Feed `docs/AI_AGENT_GUIDE.md` or mount `SKILL.md` in your AI coding agent.
"""

import argparse
import json
import os
import secrets
import sys
import urllib.parse

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
SCRIPTS_DIR = os.path.join(ROOT_DIR, "scripts")
sys.path.insert(0, SCRIPTS_DIR)

from common_env import (
    get_env_file_path,
    get_registry_path,
    get_secret,
    upsert_env_vars,
)

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")


def _mask_val(s: str, head: int = 4, tail: int = 3) -> str:
    val = str(s or "")
    if len(val) <= head + tail:
        return "***"
    return f"{val[:head]}****{val[-tail:]}"


def run_init(
    cf_token: str = None,
    domain: str = None,
    hostname: str = None,
    local_only: bool = False,
    skip_waf: bool = False,
    show_secrets: bool = False,
) -> dict:
    """Initialize local secrets, nodes_registry.json, and optionally provision Cloudflare KV/Zone/Worker."""
    from deploy_node import ensure_account_credentials, load_registry, save_registry

    env_updates = {}
    if cf_token:
        env_updates["CF_API_TOKEN"] = cf_token.strip()
    if domain:
        env_updates["CF_PORTAL_ROOT_DOMAIN"] = domain.strip().lstrip(".")
    if hostname:
        env_updates["CF_PORTAL_HOSTNAME"] = hostname.strip()

    admin_key = get_secret("PORTAL_ADMIN_KEY")
    if not admin_key:
        admin_key = secrets.token_urlsafe(24)
        env_updates["PORTAL_ADMIN_KEY"] = admin_key

    report_secret = get_secret("PORTAL_REPORT_SECRET")
    if not report_secret:
        report_secret = secrets.token_urlsafe(24)
        env_updates["PORTAL_REPORT_SECRET"] = report_secret

    if env_updates:
        env_path = upsert_env_vars(env_updates)
        print(f"[+] 已更新本地环境配置文件: {env_path}")

    reg = load_registry()
    reg["admin_key"] = admin_key
    wl = reg.setdefault("whitelist", {})
    admin_token = next((tk for tk, lbl in wl.items() if "admin" in str(lbl).lower() or "管理员" in str(lbl)), None)
    if not admin_token:
        # 16-char URL-safe token (~96 bits entropy) fits offline QR V12 (<287 bytes) comfortably
        admin_token = secrets.token_urlsafe(12)
        wl[admin_token] = "管理员 (Admin)"
        print("[+] 已生成初始管理员一人一密订阅 Token")

    ensure_account_credentials(reg)
    save_registry(reg)
    print(f"[+] 本地注册表已就绪: {get_registry_path()}")

    root_domain = get_secret("CF_PORTAL_ROOT_DOMAIN").strip().lstrip(".")
    portal_host = get_secret("CF_PORTAL_HOSTNAME", f"sub.{root_domain}" if root_domain else "").strip()

    if not local_only:
        if not get_secret("CF_API_TOKEN") and not get_secret("CF_API_KEY"):
            raise RuntimeError("未检测到 CF_API_TOKEN！请先在 .env 中填入 CF_API_TOKEN 和 CF_PORTAL_ROOT_DOMAIN，或加 --local-only")
        if not root_domain:
            raise RuntimeError("未检测到 CF_PORTAL_ROOT_DOMAIN！请在 .env 中填入你的托管域名 (如 example.com)")

        from cf_edge import harden_portal_zone
        from update_worker_portal import get_portal_config, update_portal

        print("\n[1/3] 自动推导 Cloudflare Account ID / Zone ID 并就绪 PORTAL_KV...")
        pcfg = get_portal_config(auto_provision=True)
        portal_host = pcfg["custom_hostname"]
        print(f"  - Account ID : {pcfg['account_id']}")
        print(f"  - Zone ID    : {pcfg['zone_id']} ({pcfg['root_domain']})")
        print(f"  - PORTAL_KV  : {pcfg['kv_id']}")

        print("\n[2/3] 执行订阅域名安全基线加固 (强制 ECH=off 防国内阻断 + HSTS + 防扫描 WAF + 15次/10s 限频)...")
        harden_portal_zone(zone=pcfg["root_domain"], host=portal_host, ech="off", skip_waf=skip_waf)

        print("\n[3/3] 部署全加密私有订阅门户 Worker 并挂载自定义域名...")
        update_portal(
            nodes=reg.get("nodes", []),
            whitelist_map=reg.get("whitelist"),
            admin_key=admin_key,
            accounts_map=reg.get("accounts"),
            report_secret=report_secret,
            bind_domain=True,
        )

    disp_tk = admin_token if show_secrets else _mask_val(admin_token, 4, 3)
    disp_ak = admin_key if show_secrets else _mask_val(admin_key, 4, 3)
    host_disp = portal_host or "sub.<你的域名>"
    enc_tk = urllib.parse.quote(admin_token, safe="") if show_secrets else "<ADMIN_TOKEN>"

    print("\n" + "=" * 72)
    print(" 🎉 Sharizilla-NatNet 控制面初始化完成！")
    print("=" * 72)
    print(f" 🌐 私有门户控制台 : https://{host_disp}/?token={enc_tk}")
    print(f" 🛡️ 流量审计看板   : https://{host_disp}/admin?key={admin_key if show_secrets else '<PORTAL_ADMIN_KEY>'}")
    print(f" 🔑 管理员 Token   : {disp_tk} (完整明文存放在 nodes_registry.json，加 --show-secrets 可直接显示)")
    print(f" 🔐 后台 Admin Key : {disp_ak} (完整明文存放在 .env 的 PORTAL_ADMIN_KEY)")
    print("=" * 72)
    return {"admin_token": admin_token, "portal_host": host_disp}


def cmd_init(args):
    run_init(
        cf_token=args.cf_token,
        domain=args.domain,
        hostname=args.hostname,
        local_only=args.local_only,
        skip_waf=args.skip_waf,
        show_secrets=args.show_secrets,
    )


def cmd_user(args):
    from deploy_node import ensure_account_credentials, load_registry, save_registry, sync_all_nodes_users

    reg = load_registry()
    wl = reg.setdefault("whitelist", {})
    root_domain = get_secret("CF_PORTAL_ROOT_DOMAIN", "example.com").strip().lstrip(".")
    portal_host = get_secret("CF_PORTAL_HOSTNAME", f"sub.{root_domain}").strip()

    if args.user_action == "list":
        ensure_account_credentials(reg)
        accounts = reg.get("accounts") or {}
        print("=" * 68)
        print(f" 👥 白名单一人一密账号列表 (共 {len(wl)} 人)")
        print("=" * 68)
        for tk, lbl in wl.items():
            uid = (accounts.get(tk) or {}).get("uid", "?")
            tk_show = tk if args.show_secrets else _mask_val(tk, 4, 3)
            url_tk = urllib.parse.quote(tk, safe="") if args.show_secrets else "<TOKEN>"
            print(f"  • [{uid:<7}] {lbl:<16} | Token: {tk_show}")
            print(f"    门户入口: https://{portal_host}/?token={url_tk}")
        if not args.show_secrets:
            print("\n🔒 Token 已默认脱敏，追加 --show-secrets 可打印完整订阅链接。")
        return

    if args.user_action == "add":
        name = args.name.strip()
        if not name:
            raise RuntimeError("用户名称不能为空")
        tk = (args.token or secrets.token_urlsafe(12)).strip()
        wl[tk] = name
        ensure_account_credentials(reg)
        save_registry(reg)
        uid = reg["accounts"][tk]["uid"]
        print(f"[+] 已新增白名单用户: {name} (分配独立计费标识: {uid}, Token: {tk})")
        print(f"    专属门户地址: https://{portal_host}/?token={urllib.parse.quote(tk, safe='')}")
        if args.sync:
            sync_all_nodes_users()
        else:
            print("    提示: 请运行 `python natnet.py sync-users` 将新用户独立密码下发至全部小鸡与门户。")
        return

    if args.user_action == "del":
        q = args.target.strip()
        matched = [tk for tk, lbl in wl.items() if tk == q or tk.startswith(q) or lbl == q]
        if not matched:
            print(f"[Error] 未找到匹配的白名单用户或 Token: '{q}'")
            return
        for tk in matched:
            removed_lbl = wl.pop(tk)
            print(f"[-] 已移除白名单用户: {removed_lbl} ({_mask_val(tk, 4, 3)})")
        ensure_account_credentials(reg)
        save_registry(reg)
        if args.sync:
            sync_all_nodes_users()
        else:
            print("    提示: 请运行 `python natnet.py sync-users` 从小鸡与门户即时吊销该账号。")


def cmd_bootstrap(args):
    """One-shot declarative pipeline: reads bootstrap.yaml and provisions CF Edge + Nodes + Chains + Users."""
    import yaml
    from deploy_node import (
        deploy_ssh_node,
        deploy_triad_node,
        ensure_account_credentials,
        load_registry,
        register_chain_node,
        save_registry,
        sync_all_nodes_users,
    )

    cfg_path = args.config
    if not os.path.exists(cfg_path):
        raise RuntimeError(
            f"未找到一键编排配置文件: {cfg_path}\n"
            "请先复制 `bootstrap.example.yaml` 为 `bootstrap.yaml` 并填入你的参数后再执行！"
        )

    with open(cfg_path, "r", encoding="utf-8") as f:
        bcfg = yaml.safe_load(f) or {}

    cf_sec = bcfg.get("cloudflare") or {}
    narwhal_sec = bcfg.get("narwhal") or {}
    env_updates = {}
    if cf_sec.get("api_token"):
        env_updates["CF_API_TOKEN"] = str(cf_sec["api_token"]).strip()
    if cf_sec.get("root_domain"):
        env_updates["CF_PORTAL_ROOT_DOMAIN"] = str(cf_sec["root_domain"]).strip().lstrip(".")
    if cf_sec.get("portal_hostname"):
        env_updates["CF_PORTAL_HOSTNAME"] = str(cf_sec["portal_hostname"]).strip()
    if narwhal_sec.get("api_key"):
        env_updates["NARWHAL_API_KEY"] = str(narwhal_sec["api_key"]).strip()
    if env_updates:
        upsert_env_vars(env_updates)

    print("🚀 [Step 1/4] 初始化 Cloudflare 边缘控制面与密钥体系...")
    run_init(
        skip_waf=bool(cf_sec.get("skip_waf", False)),
        show_secrets=bool(args.show_secrets),
    )

    # Pre-register any extra whitelist users declared in bootstrap.yaml
    extra_users = bcfg.get("users") or []
    if extra_users:
        reg = load_registry()
        wl = reg.setdefault("whitelist", {})
        existing_labels = set(wl.values())
        for item in extra_users:
            if isinstance(item, str) and item.strip() and item.strip() not in existing_labels:
                wl[secrets.token_urlsafe(12)] = item.strip()
            elif isinstance(item, dict) and item.get("name"):
                uname = str(item["name"]).strip()
                utk = str(item.get("token") or "").strip() or secrets.token_urlsafe(12)
                if uname not in existing_labels:
                    wl[utk] = uname
        ensure_account_credentials(reg)
        save_registry(reg)

    nodes_list = bcfg.get("nodes") or []
    print(f"\n🚀 [Step 2/4] 批量部署数据面节点 (共 {len(nodes_list)} 台)...")
    for idx, ncfg in enumerate(nodes_list, 1):
        prov = str(ncfg.get("provider") or "ssh").lower()
        label = str(ncfg.get("label") or f"节点-{idx}")
        enable_vless = bool(ncfg.get("enable_vless_exit", False))
        sni = ncfg.get("sni")
        down_limit = ncfg.get("client_down_limit")
        rate_limit = int(ncfg.get("hy2_rate_limit") or 100)

        if prov == "narwhal":
            vm_id = str(ncfg.get("vm_id") or "").strip()
            if not vm_id:
                raise RuntimeError(f"nodes[{idx}] (provider=narwhal) 缺少必填字段 vm_id")
            deploy_triad_node(
                vm_id=vm_id,
                password=ncfg.get("password"),
                sni=sni,
                label=label,
                container_port=int(ncfg.get("container_port") or 443),
                hy2_rate_limit=rate_limit,
                client_down_limit=down_limit,
                enable_vless_exit=enable_vless,
            )
        else:
            host = str(ncfg.get("host") or "").strip()
            udp_ports = str(ncfg.get("udp_ports") or "").strip()
            if not host or not udp_ports:
                raise RuntimeError(f"nodes[{idx}] (provider=ssh) 必须提供 host 与 udp_ports")
            deploy_ssh_node(
                host=host,
                udp_ports_spec=udp_ports,
                label=label,
                node_id=ncfg.get("id"),
                ssh_port=int(ncfg.get("ssh_port") or 22),
                ssh_user=str(ncfg.get("ssh_user") or "root"),
                password=ncfg.get("password"),
                ssh_key=ncfg.get("ssh_key"),
                guest_hy2_port=ncfg.get("guest_hy2_port"),
                enable_vless_exit=enable_vless,
                vless_port=ncfg.get("vless_port"),
                container_port=ncfg.get("container_port"),
                sni=sni,
                region=str(ncfg.get("region") or ""),
                bw_mbps=int(ncfg.get("bw_mbps") or 100),
                hy2_rate_limit=rate_limit,
                client_down_limit=down_limit,
            )

    chains_list = bcfg.get("chains") or []
    if chains_list:
        print(f"\n🚀 [Step 3/4] 编排海外跨国链式中转拓扑 (共 {len(chains_list)} 条)...")
        for ccfg in chains_list:
            register_chain_node(
                entry_query=str(ccfg["entry"]),
                exit_query=str(ccfg["exit"]),
                title=ccfg.get("title"),
                proto=str(ccfg.get("proto") or "vless"),
            )
    else:
        print("\n🚀 [Step 3/4] 未声明链式中转拓扑，保持纯直连结构...")

    print("\n🚀 [Step 4/4] 终态核验与门户订阅汇总输出...")
    if extra_users and nodes_list:
        sync_all_nodes_users()
    from deploy_node import list_portal_nodes

    list_portal_nodes(show_secrets=bool(args.show_secrets))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="natnet",
        description="Sharizilla-NatNet: 超微 NAT 容器精益组网与 Cloudflare 边缘私有订阅门户套件",
    )
    parser.add_argument("--api-key", default=None, help="覆盖独角鲸云 API Key")
    sub = parser.add_subparsers(dest="command", required=True)

    # 1. init & bootstrap & user
    p_init = sub.add_parser("init", help="一键初始化本地密钥、自动查找/创建 CF PORTAL_KV、加固域名 (关 ECH) 并部署门户")
    p_init.add_argument("--cf-token", default=None, help="写入 .env 的 Cloudflare Scoped API Token")
    p_init.add_argument("--domain", default=None, help="写入 .env 的托管主域名 (如 example.com)")
    p_init.add_argument("--hostname", default=None, help="自定义门户完整域名 (默认 sub.<domain>)")
    p_init.add_argument("--local-only", action="store_true", help="仅生成本地 .env 随机密钥与 nodes_registry.json，暂不请求 Cloudflare")
    p_init.add_argument("--skip-waf", action="store_true", help="跳过 Custom WAF 与限频规则配置 (仅设 SSL/关 ECH)")
    p_init.add_argument("--show-secrets", action="store_true", help="直接打印生成的完整管理员 Token 与后台密码")
    p_init.set_defaults(func=cmd_init)

    p_boot = sub.add_parser("bootstrap", help="读取 bootstrap.yaml 一键跑完全栈部署 (CF 门户 + 全部节点 + 跨国组链 + 多用户)")
    p_boot.add_argument("--config", default=os.path.join(ROOT_DIR, "bootstrap.yaml"), help="编排文件路径 (默认 bootstrap.yaml)")
    p_boot.add_argument("--show-secrets", action="store_true", help="完成后直接打印明文订阅链接与密钥")
    p_boot.set_defaults(func=cmd_bootstrap)

    p_user = sub.add_parser("user", help="管理门户一人一密白名单用户 (list / add / del)")
    u_sub = p_user.add_subparsers(dest="user_action", required=True)
    u_list = u_sub.add_parser("list", help="列出全部白名单用户与订阅入口")
    u_list.add_argument("--show-secrets", action="store_true", help="打印未掩码的完整订阅 URL")
    u_add = u_sub.add_parser("add", help="新增白名单用户并分配各小鸡独立密码/UUID")
    u_add.add_argument("name", help="用户备注名称 (如 '朋友小王')")
    u_add.add_argument("--token", default=None, help="自定义订阅 Token (默认自动生成 16 位高熵短串)")
    u_add.add_argument("--sync", action="store_true", help="立即同步下发至全部小鸡与 Cloudflare 门户")
    u_del = u_sub.add_parser("del", help="移除白名单用户并吊销凭据")
    u_del.add_argument("target", help="用户名或 Token 前缀")
    u_del.add_argument("--sync", action="store_true", help="立即从小鸡与 Cloudflare 门户吊销")
    p_user.set_defaults(func=cmd_user)

    # 2. Node deployment (Narwhal API + Generic SSH NAT)
    p_dep_nw = sub.add_parser("deploy-vpn", help="[独角鲸云 API 模式] 自动申请 10 个离散 UDP 端口并一键部署节点同步门户")
    p_dep_nw.add_argument("vm_id", help="独角鲸云实例 UUID")
    p_dep_nw.add_argument("--label", default=None, help="节点展示名称 (如 '🇯🇵 日本' 或 '🇺🇸 美南')")
    p_dep_nw.add_argument("--password", default=None, help="SSH root 回退密码 (默认从 API 读取)")
    p_dep_nw.add_argument("--enable-vless-exit", action="store_true", help="作为海外中转落地机额外开启 VLESS-Reality 引擎")
    p_dep_nw.add_argument("--sni", default="itunes.apple.com", help="REALITY 伪装 SNI (默认 itunes.apple.com)")
    p_dep_nw.add_argument("--container-port", type=int, default=443, help="容器内 VLESS 监听端口 (默认 443)")
    p_dep_nw.add_argument("--hy2-rate-limit", type=int, default=100, help="服务端 Hy2 速率上限 Mbps")
    p_dep_nw.add_argument("--client-down-limit", type=int, default=None, help="客户端下行速率上限 Mbps")
    p_dep_nw.add_argument("--rotate-keys", action="store_true", help="强制轮换节点密码与密钥对")

    p_dep_ssh = sub.add_parser("deploy-ssh", help="[通用任意 NAT/VPS 模式] 免云厂商 API，通过标准 SSH 部署任意 NAT 容器或独立 VPS")
    p_dep_ssh.add_argument("--host", required=True, help="公网入口 IP 或域名")
    p_dep_ssh.add_argument("--udp-ports", required=True, help="可用外网 UDP 端口范围或列表 (如 '40101-40110' 或 '40101,40105,40109')")
    p_dep_ssh.add_argument("--label", required=True, help="节点展示名称 (如 '🇭🇰 香港' 或 '🇩🇪 德国')")
    p_dep_ssh.add_argument("--id", default=None, help="可选自定义实例短 ID (默认按 host:port 自动生成)")
    p_dep_ssh.add_argument("--ssh-port", type=int, default=22, help="外网 SSH 端口 (默认 22)")
    p_dep_ssh.add_argument("--ssh-user", default="root", help="SSH 用户名 (默认 root)")
    p_dep_ssh.add_argument("--password", default=None, help="SSH 登录密码 (若尚未配置公钥免密)")
    p_dep_ssh.add_argument("--ssh-key", default=None, help="自定义 SSH 私钥路径 (默认自动尝试 ~/.ssh/id_ed25519 或 id_rsa)")
    p_dep_ssh.add_argument(
        "--guest-hy2-port",
        type=int,
        default=None,
        help="若宿主机将多个外网 UDP 端口 DNAT 到容器单端口 (如 8443) 请指定；不传则默认 1:1 内外同端口直监",
    )
    p_dep_ssh.add_argument("--enable-vless-exit", action="store_true", help="作为海外中转落地机额外开启 VLESS-Reality 引擎")
    p_dep_ssh.add_argument("--vless-port", type=int, default=None, help="外网可用 TCP 端口 (启用 --enable-vless-exit 时必填)")
    p_dep_ssh.add_argument("--container-port", type=int, default=None, help="容器内 VLESS 监听端口 (默认与 --vless-port 同端口)")
    p_dep_ssh.add_argument("--sni", default="itunes.apple.com", help="REALITY 伪装 SNI")
    p_dep_ssh.add_argument("--region", default="", help="两位国家/地区代码 (如 JP, HK, SG, US, DE，用于智能带宽收敛)")
    p_dep_ssh.add_argument("--bw-mbps", type=int, default=100, help="机器峰值带宽 Mbps (默认 100)")
    p_dep_ssh.add_argument("--hy2-rate-limit", type=int, default=100, help="服务端 Hy2 速率上限 Mbps")
    p_dep_ssh.add_argument("--client-down-limit", type=int, default=None, help="客户端下行速率上限 Mbps")
    p_dep_ssh.add_argument("--rotate-keys", action="store_true", help="强制轮换节点密码与密钥对")

    # 3. Topology, Sync & Audit
    p_nodes = sub.add_parser("nodes", help="查看当前私有订阅门户节点池与订阅链接")
    p_nodes.add_argument("--show-secrets", action="store_true", help="打印未脱敏的明文节点 URI")

    p_chain = sub.add_parser("chain", help="编排或移除海外跨国链式中转节点 (入口 Hy2 -> 出口 VLESS-Reality / Hy2)")
    p_chain.add_argument("--entry", help="前置直连入口节点关键字或 ID (如 '日本')")
    p_chain.add_argument("--exit", help="海外落地出口节点关键字或 ID (如 '美南')")
    p_chain.add_argument("--title", help="自定义链式节点名称 (如 '🇺🇸 美南-中转')")
    p_chain.add_argument("--proto", choices=["vless", "hy2"], default="vless", help="第二跳协议 (默认 vless，宿主机 TCP 故障可备选 hy2)")
    p_chain.add_argument("--delete", help="按关键字或 ID 删除指定节点")
    p_chain.add_argument("--cascade", action="store_true", help="删除入口节点时级联移除依赖它的链式节点")
    p_chain.add_argument("--list", action="store_true", help="列出全部节点")
    p_chain.add_argument("--show-secrets", action="store_true", help="配合 --list 显示明文链接")

    sub.add_parser("sync-users", help="将本地白名单一人一密、瘦身内核与流量上报全量同步至所有小鸡及 CF 门户")
    sub.add_parser("sync-portal", help="仅热更新 Cloudflare Worker 订阅门户配置")

    p_audit = sub.add_parser("audit", help="一键审计实例状态、单账号月流量报表与 PORTAL_KV 境外 IP 泄露告警")
    p_audit.add_argument("--reset-kv", default=None, help="清理指定 Token 或 all 的 KV 访问 IP 记录")
    p_audit.add_argument("--reset-traffic", default=None, help="清零指定 UID (如 u_1) 或 all 的当月流量")

    # 4. Cloudflare Edge Tools
    p_cf = sub.add_parser("cf", help="Cloudflare 边缘控制面工具组 (list-zones / set-ech / add-dns / harden-zone)")
    p_cf.add_argument("cf_args", nargs=argparse.REMAINDER, help="传递给 cf_edge.py 的子命令参数")

    # 5. Narwhal Cloud Provider Tools
    p_mkt = sub.add_parser("market", help="[独角鲸云] 浏览市场方案并自动识别被墙/套CF避坑标签")
    p_mkt.add_argument("--max-price", type=float, default=None, help="最高月付美元价格 (如 0.50)")
    p_mkt.add_argument("--region", default=None, help="按地区筛选 (如 JP, HK, SG, US)")
    p_mkt.add_argument("--in-stock", dest="in_stock", action="store_true", default=True, help="仅看有货方案 (默认)")
    p_mkt.add_argument("--all", dest="in_stock", action="store_false", help="包含缺货方案 (便于获取方案 ID 蹲守)")
    p_mkt.add_argument("--safe-only", action="store_true", help="严格过滤商家描述含被墙/套CF/纯落地的方案")
    p_mkt.add_argument("--limit", type=int, default=15, help="最多显示条数")

    p_spd = sub.add_parser("test-speed", help="[独角鲸云] 对指定母鸡发起中国三网实时延迟与丢包测速")
    p_spd.add_argument("machine_id", help="母鸡 UUID")

    p_buy = sub.add_parser("buy", help="[独角鲸云] 下单购买指定方案 (自动适配 Alpine 容器镜像)")
    p_buy.add_argument("plan_id", help="方案 UUID")
    p_buy.add_argument("--os-id", default=None, help="手动指定镜像 ID")
    p_buy.add_argument("--no-auto-renew", action="store_true", help="关闭自动续费")

    p_snp = sub.add_parser("snipe", help="[独角鲸云] 防封低频蹲守缺货方案 (15~25s 随机抖动 + 429 自动熔断)")
    p_snp.add_argument("plan_id", help="方案 UUID")
    p_snp.add_argument("--os-id", default=None, help="手动指定镜像 ID")
    p_snp.add_argument("--no-auto-renew", action="store_true", help="关闭自动续费")

    sub.add_parser("profile", help="[独角鲸云] 查看账户余额与 TOTP 安全状态")
    sub.add_parser("vms", help="[独角鲸云] 列出名下全部容器实例")
    p_vm = sub.add_parser("vm", help="[独角鲸云] 查看指定实例 JSON 详情")
    p_vm.add_argument("vm_id", help="实例 UUID")
    p_act = sub.add_parser("action", help="[独角鲸云] 实例电源与密码操作 (start/stop/restart/reset-pw/renew)")
    p_act.add_argument("vm_id", help="实例 UUID")
    p_act.add_argument("action", choices=["start", "stop", "restart", "reset-pw", "renew"])
    p_pf = sub.add_parser("port-forwards", help="[独角鲸云] 查看实例端口映射表")
    p_pf.add_argument("vm_id", help="实例 UUID")

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()

    if hasattr(args, "func"):
        args.func(args)
        return

    cmd = args.command
    if cmd == "deploy-vpn":
        from deploy_node import deploy_triad_node

        deploy_triad_node(
            vm_id=args.vm_id,
            api_key=args.api_key,
            password=args.password,
            sni=args.sni,
            label=args.label,
            container_port=args.container_port,
            hy2_rate_limit=args.hy2_rate_limit,
            client_down_limit=args.client_down_limit,
            enable_vless_exit=args.enable_vless_exit,
            rotate_keys=args.rotate_keys,
        )
    elif cmd == "deploy-ssh":
        from deploy_node import deploy_ssh_node

        deploy_ssh_node(
            host=args.host,
            udp_ports_spec=args.udp_ports,
            label=args.label,
            node_id=args.id,
            ssh_port=args.ssh_port,
            ssh_user=args.ssh_user,
            password=args.password,
            ssh_key=args.ssh_key,
            guest_hy2_port=args.guest_hy2_port,
            enable_vless_exit=args.enable_vless_exit,
            vless_port=args.vless_port,
            container_port=args.container_port,
            sni=args.sni,
            region=args.region,
            bw_mbps=args.bw_mbps,
            hy2_rate_limit=args.hy2_rate_limit,
            client_down_limit=args.client_down_limit,
            rotate_keys=args.rotate_keys,
        )
    elif cmd == "nodes":
        from deploy_node import list_portal_nodes

        list_portal_nodes(show_secrets=args.show_secrets)
    elif cmd == "chain":
        from deploy_node import delete_portal_node, list_portal_nodes, register_chain_node

        if args.delete:
            delete_portal_node(args.delete, cascade=args.cascade)
        elif args.list or (not args.entry and not args.exit):
            list_portal_nodes(show_secrets=args.show_secrets)
        elif not args.entry or not args.exit:
            print("[Error] 创建链式中转必须同时提供 --entry 与 --exit")
        else:
            register_chain_node(args.entry, args.exit, title=args.title, proto=args.proto)
    elif cmd == "sync-users":
        from deploy_node import sync_all_nodes_users

        sync_all_nodes_users(api_key=args.api_key)
    elif cmd == "sync-portal":
        from deploy_node import sync_to_portal

        sync_to_portal()
    elif cmd == "audit":
        from deploy_node import audit_portal_and_vms

        audit_portal_and_vms(api_key=args.api_key, reset_kv_token=args.reset_kv, reset_traffic=args.reset_traffic)
    elif cmd == "cf":
        import cf_edge

        sys.argv = ["cf_edge.py", *(args.cf_args or ["--help"])]
        cf_edge.main()
    elif cmd in ("market", "test-speed", "buy", "snipe", "profile", "vms", "vm", "action", "port-forwards"):
        import narwhal_provider as np

        dispatch = {
            "market": np.cmd_market,
            "test-speed": np.cmd_test_speed,
            "buy": np.cmd_buy,
            "snipe": np.cmd_snipe,
            "profile": np.cmd_profile,
            "vms": np.cmd_vms,
            "vm": np.cmd_vm_detail,
            "action": np.cmd_vm_action,
            "port-forwards": np.cmd_port_forwards,
        }
        dispatch[cmd](args)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Cloudflare Edge Control-Plane Automation (cf_edge.py) for Sharizilla-NatNet.
Provides:
  - Auto-discovery of Cloudflare Account ID & Zone ID from root domain
  - Automatic creation/reuse of PORTAL_KV namespace
  - Worker Custom Domain attachment & workers.dev subdomain lockdown
  - Fail-Closed Zone baseline hardening (ECH=off for CN direct reachability, HSTS, scanner WAF, 15req/10s rate limit)
  - Safe DNS record management (strictly warning against proxying VPS node IPs)
"""

import argparse
import ipaddress
import json
import os
import re
import sys

import requests

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common_env import get_secret, iter_proxy_channels

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

CF_API_BASE = "https://api.cloudflare.com/client/v4"
_PREFERRED_PROXY_LABEL = None

DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+\.?$"
)

WAF_SCANNER_UA_CLAUSES = (
    'lower(http.user_agent) contains "sqlmap"'
    ' or lower(http.user_agent) contains "nuclei"'
    ' or lower(http.user_agent) contains "nikto"'
    ' or lower(http.user_agent) contains "gobuster"'
    ' or lower(http.user_agent) contains "ffuf"'
    ' or lower(http.user_agent) contains "dirbuster"'
    ' or lower(http.user_agent) contains "wfuzz"'
    ' or lower(http.user_agent) contains "feroxbuster"'
    ' or lower(http.user_agent) contains "zgrab"'
    ' or lower(http.user_agent) contains "masscan"'
)


def cf_request(method: str, url: str, timeout: int = 15, **kwargs) -> requests.Response:
    """Execute Cloudflare HTTP request with cached working channel and local proxy fallback."""
    global _PREFERRED_PROXY_LABEL
    errors = []
    last_resp = None
    for label, proxies, _, is_direct, trust_env in iter_proxy_channels(
        preferred_label=_PREFERRED_PROXY_LABEL, include_env=True
    ):
        req_timeout = min(timeout, 6) if is_direct else timeout
        try:
            with requests.Session() as sess:
                sess.trust_env = trust_env
                resp = sess.request(method, url, timeout=req_timeout, proxies=proxies, **kwargs)
            if resp.status_code in (502, 503, 504):
                last_resp = resp
                errors.append(f"{label}: HTTP {resp.status_code}")
                continue
            _PREFERRED_PROXY_LABEL = label
            return resp
        except requests.RequestException as exc:
            errors.append(f"{label}: {exc}")
    if last_resp is not None:
        return last_resp
    raise RuntimeError(f"Cloudflare HTTP 请求失败 ({method} {url}): {'; '.join(errors)}")


def get_cf_headers(json_content: bool = True) -> dict:
    token = get_secret("CF_API_TOKEN")
    key = get_secret("CF_API_KEY")
    email = get_secret("CF_API_EMAIL")
    if token:
        headers = {"Authorization": f"Bearer {token}", "User-Agent": "Sharizilla-NatNet/1.0"}
    elif key and email:
        headers = {
            "X-Auth-Email": email,
            "X-Auth-Key": key,
            "User-Agent": "Sharizilla-NatNet/1.0",
        }
    else:
        raise RuntimeError("缺少 Cloudflare 凭据，请在 .env 中配置 CF_API_TOKEN (推荐 Scoped Token)")
    if json_content:
        headers["Content-Type"] = "application/json"
    return headers


def resolve_zone_and_account(root_domain: str = None) -> tuple[str, str, str]:
    """Resolve (account_id, zone_id, normalized_domain) automatically via Cloudflare Zones API."""
    domain = (root_domain or get_secret("CF_PORTAL_ROOT_DOMAIN")).strip().lstrip(".")
    if not domain:
        raise RuntimeError("未指定主域名，请在 .env 中设置 CF_PORTAL_ROOT_DOMAIN=example.com")
    headers = get_cf_headers()
    r = cf_request("GET", f"{CF_API_BASE}/zones", headers=headers, params={"name": domain}, timeout=15)
    if not r.ok:
        raise RuntimeError(f"查询域名 Zone 失败 (HTTP {r.status_code}): {r.text}")
    results = r.json().get("result") or []
    if not results:
        raise RuntimeError(
            f"在当前 Cloudflare 账号/Token 权限下未找到域名 '{domain}'。"
            "请确认域名已添加至 Cloudflare 且 API Token 包含该 Zone 权限。"
        )
    z = results[0]
    zone_id = z["id"]
    account_id = get_secret("CF_ACCOUNT_ID") or (z.get("account") or {}).get("id") or ""
    if not account_id:
        raise RuntimeError("无法从 Zone 响应推导 CF_ACCOUNT_ID，请在 .env 中手动补充 CF_ACCOUNT_ID")
    return account_id, zone_id, domain


def ensure_kv_namespace(account_id: str, title: str = "PORTAL_KV") -> str:
    """Find existing KV namespace by ID or title, or create a new one if absent."""
    configured_id = get_secret("CF_PORTAL_KV_ID")
    headers = get_cf_headers()

    for page in range(1, 10):
        r = cf_request(
            "GET",
            f"{CF_API_BASE}/accounts/{account_id}/storage/kv/namespaces",
            headers=headers,
            params={"page": page, "per_page": 50},
            timeout=15,
        )
        if not r.ok:
            raise RuntimeError(f"读取 Workers KV 列表失败 (HTTP {r.status_code}): {r.text}")
        items = r.json().get("result") or []
        for ns in items:
            if configured_id and ns.get("id") == configured_id:
                return configured_id
            if not configured_id and ns.get("title") == title:
                return ns["id"]
        if len(items) < 50:
            break

    cr = cf_request(
        "POST",
        f"{CF_API_BASE}/accounts/{account_id}/storage/kv/namespaces",
        headers=headers,
        json={"title": title},
        timeout=15,
    )
    if not cr.ok or not cr.json().get("success"):
        raise RuntimeError(f"自动创建 KV 命名空间 '{title}' 失败: {cr.text}")
    return cr.json()["result"]["id"]


def ensure_worker_custom_domain_and_lockdown(
    account_id: str,
    zone_id: str,
    script_name: str,
    hostname: str,
) -> None:
    """Bind custom domain (e.g. sub.example.com) to the Worker and disable *.workers.dev public preview."""
    headers = get_cf_headers()

    # 1. Disable *.workers.dev preview route to prevent bypassing Zone WAF / Rate Limit
    sub_r = cf_request(
        "POST",
        f"{CF_API_BASE}/accounts/{account_id}/workers/scripts/{script_name}/subdomain",
        headers=headers,
        json={"enabled": False},
        timeout=15,
    )
    if sub_r.ok:
        print(f"  - 已锁定关闭 {script_name}.*.workers.dev 裸预览入口")

    # 2. Check existing custom domains
    dom_url = f"{CF_API_BASE}/accounts/{account_id}/workers/domains"
    dr = cf_request("GET", dom_url, headers=headers, timeout=15)
    if dr.ok:
        for item in dr.json().get("result") or []:
            if str(item.get("hostname") or "").lower() == hostname.lower():
                if item.get("service") == script_name:
                    print(f"  - Worker 自定义域名已绑定就绪: https://{hostname} -> {script_name}")
                    return

    put_r = cf_request(
        "PUT",
        dom_url,
        headers=headers,
        json={
            "environment": "production",
            "hostname": hostname,
            "service": script_name,
            "zone_id": zone_id,
        },
        timeout=20,
    )
    if put_r.ok and put_r.json().get("success"):
        print(f"  - 成功挂载 Worker 自定义域名并自动签发边缘证书: https://{hostname} -> {script_name}")
    else:
        print(
            f"  - [Warning] 自动挂载 Worker Custom Domain 返回 HTTP {put_r.status_code}: {put_r.text}\n"
            f"    (请确认 Token 具备 Workers Scripts:Edit 与 Zone DNS:Edit 权限，或在 CF 控制台 Workers -> {script_name} -> Custom Domains 手动添加 {hostname})"
        )


def _split_top_level_or(expr: str) -> list[str]:
    parts = []
    depth = 0
    in_str = False
    escape = False
    buf = []
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if in_str:
            buf.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            buf.append(ch)
            i += 1
            continue
        if ch == "(":
            depth += 1
            buf.append(ch)
            i += 1
            continue
        if ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
            i += 1
            continue
        if depth == 0 and expr[i : i + 4].lower() == " or ":
            part = "".join(buf).strip()
            if part:
                parts.append(part)
            buf = []
            i += 4
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _merge_ratelimit_rule(
    target_host: str,
    base_expr: str,
    base_desc: str,
    matched_existing_rules: list[dict],
    extra_rl_expr: str = "",
    replace_merged: bool = False,
) -> tuple[str, str, list[str]]:
    """Preserve sibling host clauses inside a merged Free-plan rate-limit rule unless explicitly replaced."""
    preserved_clauses = []
    preserved_hosts = []

    if extra_rl_expr and extra_rl_expr.strip():
        clause = extra_rl_expr.strip()
        if not (clause.startswith("(") and clause.endswith(")")):
            clause = f"({clause})"
        preserved_clauses.append(clause)
        preserved_hosts.extend(
            h for h in re.findall(r'http\.host\s+eq\s+"([^"]+)"', clause) if h.lower() != target_host.lower()
        )
    elif not replace_merged:
        for r in matched_existing_rules:
            old_expr = str(r.get("expression") or "").strip()
            if not old_expr:
                continue
            other_hosts = [
                h for h in re.findall(r'http\.host\s+eq\s+"([^"]+)"', old_expr) if h.lower() != target_host.lower()
            ]
            if not other_hosts:
                continue
            clauses = _split_top_level_or(old_expr)
            kept_from_rule = [c for c in clauses if f'http.host eq "{target_host}"' not in c]
            if not kept_from_rule:
                raise RuntimeError(
                    f"检测到现有合并限频规则包含其他受保护主机 ({', '.join(sorted(set(other_hosts)))})，"
                    "但无法安全拆分原表达式。为防止误删其他主机防护已中止，请手动传 --replace-merged-rl。"
                )
            for c in kept_from_rule:
                if c not in preserved_clauses:
                    preserved_clauses.append(c)
            preserved_hosts.extend(other_hosts)

    unique_hosts = sorted(set(preserved_hosts))
    if preserved_clauses:
        merged_expr = " or ".join([base_expr, *preserved_clauses])
        merged_desc = f"{base_desc} [+ merged: {', '.join(unique_hosts)}]" if unique_hosts else f"{base_desc} [+ custom]"
        return merged_expr, merged_desc, unique_hosts
    return base_expr, base_desc, []


def _read_ruleset_fail_closed(headers: dict, ep_url: str, label: str, protect_hint: str) -> list[dict]:
    resp = cf_request("GET", ep_url, headers=headers, timeout=15)
    if resp.status_code == 404:
        return []
    try:
        payload = resp.json() if resp.ok else {}
    except ValueError:
        payload = {}
    if not resp.ok or not payload.get("success"):
        raise RuntimeError(
            f"安全中止 (Fail-Closed): 读取现有 {label} 规则集失败 (HTTP {resp.status_code})。"
            f"为防止意外抹除{protect_hint}，已拒绝覆盖 PUT（若 Token 未授予 WAF/RateLimit 权限可加 --skip-waf 仅执行基础 TLS/ECH 加固）。"
        )
    return (payload.get("result") or {}).get("rules") or []


def harden_portal_zone(
    zone: str = None,
    host: str = None,
    ech: str = "off",
    http3: str = "off",
    ipv6: str = "off",
    zero_rtt: str = "off",
    ratelimit: int = 15,
    ratelimit_paths: list[str] = None,
    extra_rl_expr: str = "",
    replace_merged_rl: bool = False,
    hsts: bool = True,
    skip_waf: bool = False,
) -> None:
    """Apply baseline Zone hardening: SSL strict, ECH=off (critical for CN direct), HSTS, WAF, and Rate Limit."""
    _, zone_id, norm_zone = resolve_zone_and_account(zone)
    headers = get_cf_headers()
    target_host = (host or get_secret("CF_PORTAL_HOSTNAME") or f"sub.{norm_zone}").strip()

    print(f"[*] 正在加固 Cloudflare 域名基线: {norm_zone} (门户主机: {target_host})")
    zone_settings = [
        ("ssl", "strict"),
        ("always_use_https", "on"),
        ("min_tls_version", "1.2"),
        ("tls_1_3", "on"),
        ("ech", ech),
        ("http3", http3),
        ("ipv6", ipv6),
        ("0rtt", zero_rtt),
        ("email_obfuscation", "off"),
    ]
    for setting_id, val in zone_settings:
        sr = cf_request(
            "PATCH",
            f"{CF_API_BASE}/zones/{zone_id}/settings/{setting_id}",
            headers=headers,
            json={"value": val},
            timeout=15,
        )
        print(f"  - setting[{setting_id}={val}]: HTTP {sr.status_code}")

    if hsts:
        hsts_val = {
            "strict_transport_security": {
                "enabled": True,
                "max_age": 31536000,
                "include_subdomains": False,
                "preload": False,
                "nosniff": True,
            }
        }
        hr = cf_request(
            "PATCH",
            f"{CF_API_BASE}/zones/{zone_id}/settings/security_header",
            headers=headers,
            json={"value": hsts_val},
            timeout=15,
        )
        print(f"  - setting[HSTS max-age=31536000, nosniff=True]: HTTP {hr.status_code}")

    bm_payload = {
        "is_robots_txt_managed": False,
        "bot_preference_sync_enabled": False,
        "ai_training": "disabled",
        "ai_user": "disabled",
        "ai_search": "disabled",
    }
    bm = cf_request("PUT", f"{CF_API_BASE}/zones/{zone_id}/bot_management", headers=headers, json=bm_payload, timeout=15)
    print(f"  - bot_management (禁用托管 robots.txt 防泄露特征): HTTP {bm.status_code}")
    cf_request(
        "POST",
        f"{CF_API_BASE}/zones/{zone_id}/purge_cache",
        headers=headers,
        json={"files": [f"https://{target_host}/robots.txt"]},
        timeout=15,
    )

    if skip_waf:
        print("  - [Info] 已按参数跳过 Custom WAF 与 Rate Limit 规则集配置")
        return

    scanner_clause = (
        "(len(http.user_agent) eq 0"
        f" or {WAF_SCANNER_UA_CLAUSES}"
        ' or starts_with(lower(http.request.uri.path), "/.env")'
        ' or starts_with(lower(http.request.uri.path), "/.git")'
        ' or starts_with(lower(http.request.uri.path), "/wp-login")'
        ' or starts_with(lower(http.request.uri.path), "/wp-admin")'
        ' or starts_with(lower(http.request.uri.path), "/xmlrpc.php")'
        ' or starts_with(lower(http.request.uri.path), "/phpinfo"))'
    )
    waf_expr = f'(http.host eq "{target_host}" and {scanner_clause})'
    waf_desc = f"Block empty UA, vulnerability scanners, and common probe paths on {target_host}"
    waf_ep_url = f"{CF_API_BASE}/zones/{zone_id}/rulesets/phases/http_request_firewall_custom/entrypoint"
    existing_waf_raw = _read_ruleset_fail_closed(headers, waf_ep_url, "Custom WAF", "同 Zone 下其他主机的 WAF 规则")
    existing_waf_rules = []
    for r in existing_waf_raw:
        desc = str(r.get("description") or "")
        expr = str(r.get("expression") or "")
        is_target = desc == waf_desc or (
            desc.startswith("Block empty UA, vulnerability scanners") and f'http.host eq "{target_host}"' in expr
        )
        if not is_target:
            existing_waf_rules.append(
                {k: v for k, v in r.items() if k in ("action", "expression", "description", "enabled", "action_parameters", "logging")}
            )
    merged_waf_rules = existing_waf_rules + [
        {"action": "block", "expression": waf_expr, "description": waf_desc, "enabled": True}
    ]
    waf_res = cf_request("PUT", waf_ep_url, headers=headers, json={"rules": merged_waf_rules}, timeout=15)
    print(f"  - Custom WAF (拦截空 UA/扫描器/敏感探测路径, 保留 {len(existing_waf_rules)} 条既有规则): HTTP {waf_res.status_code}")

    if ratelimit_paths:
        path_clause = " or ".join(f'starts_with(lower(http.request.uri.path), "{p.lower()}")' for p in ratelimit_paths)
        rl_base_expr = f'(http.host eq "{target_host}" and ({path_clause}))'
        rl_base_desc = f"Protect {target_host} ({', '.join(ratelimit_paths)}) from brute-force ({ratelimit} req/10s)"
    else:
        rl_base_expr = f'(http.host eq "{target_host}")'
        rl_base_desc = f"Protect {target_host} from brute-force ({ratelimit} req/10s)"

    rl_ep_url = f"{CF_API_BASE}/zones/{zone_id}/rulesets/phases/http_ratelimit/entrypoint"
    existing_rl = _read_ruleset_fail_closed(headers, rl_ep_url, "Rate Limit", "同 Zone 其他受保护主机子句")
    other_rl = []
    matched_rl = []
    for r in existing_rl:
        desc = str(r.get("description") or "")
        expr = str(r.get("expression") or "")
        if desc.startswith(f"Protect {target_host}") or f'http.host eq "{target_host}"' in expr:
            matched_rl.append(r)
        else:
            other_rl.append(
                {k: v for k, v in r.items() if k in ("action", "expression", "description", "enabled", "ratelimit", "action_parameters", "logging")}
            )
    rl_expr, rl_desc, preserved_hosts = _merge_ratelimit_rule(
        target_host=target_host,
        base_expr=rl_base_expr,
        base_desc=rl_base_desc,
        matched_existing_rules=matched_rl,
        extra_rl_expr=extra_rl_expr,
        replace_merged=replace_merged_rl,
    )
    merged_rl_rules = other_rl + [
        {
            "action": "block",
            "expression": rl_expr,
            "description": rl_desc,
            "enabled": True,
            "ratelimit": {
                "characteristics": ["cf.colo.id", "ip.src"],
                "period": 10,
                "requests_per_period": int(ratelimit),
                "mitigation_timeout": 10,
            },
        }
    ]
    rl_res = cf_request("PUT", rl_ep_url, headers=headers, json={"rules": merged_rl_rules}, timeout=15)
    if preserved_hosts:
        print(f"  - [Info] 自动保留合并限频规则中的其他主机: {', '.join(preserved_hosts)}")
    print(f"  - Rate Limit 防爆破限频 ({ratelimit} 次/10秒): HTTP {rl_res.status_code}")


def _infer_record_type(value: str, explicit_type: str = None) -> str:
    if explicit_type:
        return explicit_type.upper()
    val = value.strip()
    try:
        ip_obj = ipaddress.ip_address(val)
        return "A" if ip_obj.version == 4 else "AAAA"
    except ValueError:
        pass
    if " " not in val and "=" not in val and ":" not in val and DOMAIN_PATTERN.match(val):
        return "CNAME"
    return "TXT"


def cmd_list_zones(_args):
    headers = get_cf_headers()
    r = cf_request("GET", f"{CF_API_BASE}/zones", headers=headers, timeout=15)
    if not r.ok:
        print(f"获取域名列表失败: HTTP {r.status_code} {r.text}")
        return
    zones = r.json().get("result") or []
    print(f"=== Cloudflare 托管域名总览 (共 {len(zones)} 个) ===")
    for z in zones:
        ech_r = cf_request("GET", f"{CF_API_BASE}/zones/{z['id']}/settings/ech", headers=headers, timeout=15)
        ech_val = (ech_r.json().get("result") or {}).get("value", "unknown") if ech_r.ok else "unknown"
        acc_id = (z.get("account") or {}).get("id", "unknown")
        print(f"\n* 域名: {z['name']} (Zone ID: {z['id']} | Account ID: {acc_id} | 状态: {z['status']} | ECH: {ech_val})")
        dr = cf_request("GET", f"{CF_API_BASE}/zones/{z['id']}/dns_records", headers=headers, params={"per_page": 100}, timeout=15)
        if dr.ok:
            for rec in dr.json().get("result") or []:
                proxy_mark = "[CDN 小云朵: 开启]" if rec.get("proxied") else "[仅 DNS 解析]"
                print(f"  - [{rec['type']}] {rec['name']} -> {rec['content']} {proxy_mark}")


def cmd_set_ech(args):
    _, zone_id, norm_zone = resolve_zone_and_account(args.zone)
    headers = get_cf_headers()
    pr = cf_request(
        "PATCH",
        f"{CF_API_BASE}/zones/{zone_id}/settings/ech",
        headers=headers,
        json={"value": args.mode},
        timeout=15,
    )
    if pr.ok and pr.json().get("success"):
        print(f"[OK] 已将域名 '{norm_zone}' 的 ECH 设置为: {args.mode}")
    else:
        print(f"[Error] 更新 ECH 失败: {pr.text}")


def cmd_add_dns(args):
    _, zone_id, norm_zone = resolve_zone_and_account(args.zone)
    headers = get_cf_headers()
    rec_type = _infer_record_type(args.ip, getattr(args, "type", None))
    full_name = (
        norm_zone
        if args.name in ("@", norm_zone)
        else (args.name if args.name.endswith(f".{norm_zone}") else f"{args.name}.{norm_zone}")
    )

    if getattr(args, "create", False):
        existing = []
    else:
        dr = cf_request(
            "GET",
            f"{CF_API_BASE}/zones/{zone_id}/dns_records",
            headers=headers,
            params={"name": full_name, "type": rec_type},
            timeout=15,
        )
        existing = dr.json().get("result", []) if dr.ok else []

    if existing:
        if len(existing) > 1 and not getattr(args, "record_id", None):
            print(f"[!] {full_name} 存在多条 [{rec_type}] 记录，请指定 --record-id 或传 --create:")
            for rec in existing:
                print(f"    - id={rec['id']} content={rec['content']}")
            return
        rec_id = getattr(args, "record_id", None) or existing[0]["id"]
        target_rec = next((r for r in existing if r.get("id") == rec_id), existing[0])
        explicit_proxy = getattr(args, "proxy", None)
        proxied = (
            (bool(explicit_proxy) if explicit_proxy is not None else bool(target_rec.get("proxied", False)))
            if rec_type in ("A", "AAAA", "CNAME")
            else False
        )
    else:
        proxied = bool(getattr(args, "proxy", None)) if rec_type in ("A", "AAAA", "CNAME") else False

    payload = {"type": rec_type, "name": full_name, "ttl": 1, "proxied": proxied, "content": args.ip}
    if existing:
        ur = cf_request("PUT", f"{CF_API_BASE}/zones/{zone_id}/dns_records/{rec_id}", headers=headers, json=payload, timeout=15)
        if ur.ok and ur.json().get("success"):
            print(f"[OK] 已更新 [{rec_type}] 解析: {full_name} -> {args.ip} (Proxied: {proxied})")
        else:
            print(f"[Error] 更新 DNS 失败: {ur.text}")
    else:
        cr = cf_request("POST", f"{CF_API_BASE}/zones/{zone_id}/dns_records", headers=headers, json=payload, timeout=15)
        if cr.ok and cr.json().get("success"):
            print(f"[OK] 已创建 [{rec_type}] 解析: {full_name} -> {args.ip} (Proxied: {proxied})")
        else:
            print(f"[Error] 创建 DNS 失败: {cr.text}")


def main():
    parser = argparse.ArgumentParser(description="Sharizilla-NatNet Cloudflare 边缘控制面工具")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("list-zones", help="列出当前 Token 可见的全部托管域名、ECH 状态与 DNS 解析")

    p_ech = subparsers.add_parser("set-ech", help="开启或关闭域名 ECH（国内直连订阅域名务必保持 off）")
    p_ech.add_argument("--zone", default=None, help="根域名 (默认读取 CF_PORTAL_ROOT_DOMAIN)")
    p_ech.add_argument("--mode", choices=["on", "off"], required=True, help="ECH 开关")

    p_dns = subparsers.add_parser("add-dns", help="安全新增或更新 DNS 记录（严禁为 VPS 代理节点开启 --proxy 小云朵）")
    p_dns.add_argument("--zone", default=None, help="根域名 (默认读取 CF_PORTAL_ROOT_DOMAIN)")
    p_dns.add_argument("--name", required=True, help="主机名 (如 @ 或 www)")
    p_dns.add_argument("--ip", required=True, help="目标 IP 或记录内容")
    p_dns.add_argument("--type", choices=["A", "AAAA", "CNAME", "TXT"], default=None, help="记录类型")
    p_dns.add_argument("--record-id", default=None, help="多条同名记录时指定更新 ID")
    p_dns.add_argument("--create", action="store_true", help="强制新建而不覆盖同名记录")
    p_dns.add_argument("--proxy", dest="proxy", action="store_true", default=None, help="开启 CDN 代理 (仅限纯网页，代理节点严禁开启)")
    p_dns.add_argument("--no-proxy", dest="proxy", action="store_false", help="关闭 CDN 代理 (DNS Only)")

    p_hz = subparsers.add_parser("harden-zone", help="一键执行订阅域名安全加固 (SSL Strict + ECH=off + WAF + 15次/10s 限频)")
    p_hz.add_argument("--zone", default=None, help="根域名 (默认读取 CF_PORTAL_ROOT_DOMAIN)")
    p_hz.add_argument("--host", default=None, help="门户完整子域名 (默认 sub.<zone>)")
    p_hz.add_argument("--ech", choices=["on", "off"], default="off", help="ECH 模式 (默认 off)")
    p_hz.add_argument("--http3", choices=["on", "off"], default="off", help="HTTP/3 模式 (默认 off)")
    p_hz.add_argument("--ipv6", choices=["on", "off"], default="off", help="IPv6 开关 (默认 off 防国内移动网络绕路)")
    p_hz.add_argument("--zero-rtt", choices=["on", "off"], default="off", help="0-RTT 开关 (默认 off)")
    p_hz.add_argument("--ratelimit", type=int, default=15, help="每 10 秒单 IP 最大请求数 (默认 15)")
    p_hz.add_argument("--skip-waf", action="store_true", help="仅执行基础 TLS/ECH 加固，跳过 WAF/限频规则集")

    args = parser.parse_args()
    if args.command == "list-zones":
        cmd_list_zones(args)
    elif args.command == "set-ech":
        cmd_set_ech(args)
    elif args.command == "add-dns":
        cmd_add_dns(args)
    elif args.command == "harden-zone":
        harden_portal_zone(
            zone=args.zone,
            host=args.host,
            ech=args.ech,
            http3=args.http3,
            ipv6=args.ipv6,
            zero_rtt=args.zero_rtt,
            ratelimit=args.ratelimit,
            skip_waf=args.skip_waf,
        )


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Automated Node Deployer, Multi-User Credential Engine & Portal Sync (deploy_node.py)
Part of Sharizilla-NatNet.

Supports TWO VPS / NAT Container Modes:
  1. Narwhal Cloud API Mode (`deploy_triad_node`):
     Automatically queries VM host IP, SSH port, and provisions 10 discrete UDP port-forwards via API.
  2. Generic SSH NAT / Standalone VPS Mode (`deploy_ssh_node`):
     Works with ANY NAT VPS provider (LXC/KVM/OpenVZ) or dedicated IP VPS over standard SSH!
     Supports both 1:1 port ranges (e.g., `40101-40110` without requiring container iptables privileges)
     and DNAT port mapping (`--guest-hy2-port 8443`), across Alpine (OpenRC) and Debian/Ubuntu (systemd).
"""

import argparse
import hashlib
import io
import json
import os
import random
import re
import secrets
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import uuid

import paramiko

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)
from common_env import (
    PROJECT_ROOT,
    get_registry_path,
    get_secret,
    harden_file_permissions,
    http_request_with_fallback,
)

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

DEFAULT_API_BASE = "https://api.fuckip.me/api/v1"
DEFAULT_SNI = "itunes.apple.com"
DEFAULT_CONTAINER_PORT = 443
DEFAULT_HY2_PORT = 8443
DEFAULT_HY2_SNI = "bing.com"
DEFAULT_SSH_KEY = os.path.expanduser(r"~/.ssh/id_ed25519")
DEFAULT_SSH_PUBKEY = os.path.expanduser(r"~/.ssh/id_ed25519.pub")
DEFAULT_KNOWN_HOSTS = os.path.expanduser(r"~/.ssh/known_hosts")

# Randomized 10 frequency bands across 30000..64500 (zero static port fingerprint)
HY2_PORT_BANDS = [
    (30000, 34500),
    (35000, 38500),
    (38600, 41000),
    (41500, 46000),
    (46500, 48500),
    (49000, 53000),
    (53500, 56000),
    (56500, 59900),
    (60000, 62000),
    (62100, 64500),
]

DEFAULT_SINGBOX_LITE_REPO = "Sharizilla/Sharizilla-NatNet"
DEFAULT_SINGBOX_LITE_VERSION = "v1.14.6"
SINGBOX_CACHE_ROOT = os.path.join(PROJECT_ROOT, "cache", "sing-box-lite")
V2RAY_API_LISTEN = "127.0.0.1:10085"

SYSTEMD_SINGBOX_UNIT = """[Unit]
Description=sing-box lite service (Sharizilla-NatNet)
After=network.target nss-lookup.target

[Service]
Type=simple
Environment="GOMEMLIMIT=__GOMEMLIMIT__"
ExecStartPre=/usr/local/bin/sing-box check -c /etc/sing-box/config.json
ExecStart=/usr/local/bin/sing-box run --disable-color -D /var/lib/sing-box -c /etc/sing-box/config.json
ExecStopPre=-/usr/local/bin/report-traffic.sh --quiet
ExecReload=/bin/sh -c '/usr/local/bin/report-traffic.sh --quiet >/dev/null 2>&1 || true; /usr/local/bin/sing-box check -c /etc/sing-box/config.json && kill -HUP $MAINPID'
Restart=always
RestartSec=2
LimitNOFILE=infinity

[Install]
WantedBy=multi-user.target
"""

OPENRC_SINGBOX_INIT = """#!/sbin/openrc-run

name=$RC_SVCNAME
description="sing-box lite service"
supervisor="supervise-daemon"
command="/usr/local/bin/sing-box"
extra_commands="checkconfig"
extra_started_commands="reload"

: ${SINGBOX_CONFIG="/etc/sing-box"}

if [ -d "$SINGBOX_CONFIG" ]; then
\t_config_opt="-C $SINGBOX_CONFIG"
elif [ -z "$SINGBOX_CONFIG" ]; then
\t_config_opt=""
else
\t_config_opt="-c $SINGBOX_CONFIG"
fi

command_args="run --disable-color
\t-D ${SINGBOX_WORKDIR:-"/var/lib/sing-box"}
\t$_config_opt"

depend() {
\tafter net dns
}

checkconfig() {
\tebegin "Checking $RC_SVCNAME configuration"
\t/usr/local/bin/sing-box check $_config_opt
\teend $?
}

start_pre() {
\tcheckconfig
}

stop_pre() {
\tif [ -x /usr/local/bin/report-traffic.sh ]; then
\t\t/usr/local/bin/report-traffic.sh --quiet >/dev/null 2>&1 || true
\tfi
}

reload() {
\tebegin "Reloading $RC_SVCNAME"
\tif [ -x /usr/local/bin/report-traffic.sh ]; then
\t\t/usr/local/bin/report-traffic.sh --quiet >/dev/null 2>&1 || true
\tfi
\tcheckconfig && $supervisor "$RC_SVCNAME" --signal HUP
\teend $?
}
"""

REPORT_TRAFFIC_SCRIPT = r"""#!/bin/sh
# Zero-daemon hourly per-user traffic delta reporter for sing-box v2ray_api -> Cloudflare sub-portal
set -eu

QUIET=0
for arg in "$@"; do
    [ "$arg" = "--quiet" ] && QUIET=1
done

log_msg() {
    [ "$QUIET" -eq 0 ] && printf '%s\n' "$1" || true
}

ENV_FILE="/etc/sing-box/report.env"
PENDING_FILE="/var/lib/sing-box/traffic_pending.tsv"
LOCK_DIR="/tmp/report-traffic.lock"

[ -r "$ENV_FILE" ] || exit 0
# shellcheck disable=SC1090
. "$ENV_FILE"

[ -n "${REPORT_URL:-}" ] && [ -n "${NODE_ID:-}" ] && [ -n "${REPORT_SECRET:-}" ] || exit 0
pidof sing-box >/dev/null 2>&1 || exit 0

# Atomic lock with stale-lock recovery (>120s)
if ! mkdir "$LOCK_DIR" 2>/dev/null; then
    now_s=$(date -u +%s)
    lock_m=$(stat -c %Y "$LOCK_DIR" 2>/dev/null || echo "$now_s")
    if [ $((now_s - lock_m)) -gt 120 ]; then
        rmdir "$LOCK_DIR" 2>/dev/null || true
        mkdir "$LOCK_DIR" 2>/dev/null || exit 0
    else
        exit 0
    fi
fi

TMP_REQ="/tmp/rt_$$.req"
TMP_HDR="/tmp/rt_$$.hdr"
TMP_BIN="/tmp/rt_$$.bin"
TMP_TSV="/tmp/rt_$$.tsv"
TMP_OUT="/tmp/rt_$$.out"
cleanup() {
    rm -f "$TMP_REQ" "$TMP_HDR" "$TMP_BIN" "$TMP_TSV" "$TMP_OUT"
    rmdir "$LOCK_DIR" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# gRPC 5-byte frame header (len=2) + Protobuf QueryStatsRequest { reset: true (tag 0x10, val 0x01) }
printf '\000\000\000\000\002\020\001' > "$TMP_REQ"

if ! curl -sS --max-time 6 --http2-prior-knowledge \
    -D "$TMP_HDR" -o "$TMP_BIN" \
    -H "Content-Type: application/grpc" -H "TE: trailers" \
    --data-binary @"$TMP_REQ" \
    "http://127.0.0.1:10085/v2ray.core.app.stats.command.StatsService/QueryStats"; then
    log_msg "[WARN] gRPC QueryStats request failed"
    exit 0
fi

if ! grep -qi "^HTTP/2 200" "$TMP_HDR"; then
    log_msg "[WARN] gRPC QueryStats non-200 response"
    exit 0
fi

# Decode gRPC Protobuf QueryStatsResponse + merge pending unsent deltas via pure POSIX awk
od -An -v -tx1 "$TMP_BIN" | awk -v pending="$PENDING_FILE" '
function hex2dec(h,   i, c, v, res) {
    res = 0
    for (i = 1; i <= length(h); i++) {
        c = substr(h, i, 1)
        v = index("0123456789abcdef", tolower(c)) - 1
        if (v < 0) return 0
        res = res * 16 + v
    }
    return res
}
function read_varint(end_pos,   val, mult, byte_v) {
    val = 0
    mult = 1
    while (pos <= end_pos) {
        byte_v = b[pos++]
        val += (byte_v % 128) * mult
        if (byte_v < 128) return val
        mult *= 128
    }
    return val
}
function skip_field(wt, end_pos,   slen) {
    if (wt == 0) {
        read_varint(end_pos)
    } else if (wt == 1) {
        pos += 8
    } else if (wt == 2) {
        slen = read_varint(end_pos)
        pos += slen
    } else if (wt == 5) {
        pos += 4
    } else {
        pos = end_pos + 1
    }
}
{
    for (i = 1; i <= NF; i++) {
        n++
        b[n] = hex2dec($i)
    }
}
END {
    # Load any previously unsent pending deltas first
    if (pending != "") {
        while ((getline line < pending) > 0) {
            if (split(line, f, "\t") >= 3) {
                u = f[1]
                up[u] += f[2] + 0
                dn[u] += f[3] + 0
                seen[u] = 1
            }
        }
        close(pending)
    }

    pos = 1
    while (pos + 4 <= n) {
        pos++ # compression flag
        flen = ((b[pos] * 256 + b[pos+1]) * 256 + b[pos+2]) * 256 + b[pos+3]
        pos += 4
        fend = pos + flen - 1
        if (fend > n) fend = n
        while (pos <= fend) {
            tag = read_varint(fend)
            fn = int(tag / 8)
            wt = tag % 8
            if (fn == 1 && wt == 2) {
                mlen = read_varint(fend)
                mend = pos + mlen - 1
                if (mend > fend) mend = fend
                sname = ""
                sval = 0
                while (pos <= mend) {
                    stag = read_varint(mend)
                    sfn = int(stag / 8)
                    swt = stag % 8
                    if (sfn == 1 && swt == 2) {
                        slen = read_varint(mend)
                        send = pos + slen - 1
                        if (send > mend) send = mend
                        while (pos <= send) {
                            sname = sname sprintf("%c", b[pos++])
                        }
                    } else if (sfn == 2 && swt == 0) {
                        sval = read_varint(mend)
                    } else {
                        skip_field(swt, mend)
                    }
                }
                if (sval > 0 && sname ~ /^user>>>[^>]+>>>traffic>>>(uplink|downlink)$/) {
                    split(sname, sp, ">>>")
                    uid = sp[2]
                    dir = sp[4]
                    if (dir == "uplink") up[uid] += sval
                    else if (dir == "downlink") dn[uid] += sval
                    seen[uid] = 1
                }
            } else {
                skip_field(wt, fend)
            }
        }
        pos = fend + 1
    }

    for (u in seen) {
        if ((up[u] + 0) > 0 || (dn[u] + 0) > 0) {
            printf "%s\t%.0f\t%.0f\n", u, up[u] + 0, dn[u] + 0
        }
    }
}
' > "$TMP_TSV"

# Idle skip: zero traffic delta across all users -> zero network/KV overhead
if [ ! -s "$TMP_TSV" ]; then
    rm -f "$PENDING_FILE"
    log_msg "[SKIP] Idle (zero traffic delta)"
    exit 0
fi

USERS_JSON=$(awk -F '\t' '
BEGIN { first = 1 }
NF >= 3 {
    if (!first) printf ","
    printf "\"%s\":{\"up\":%s,\"down\":%s}", $1, $2, $3
    first = 0
}
' "$TMP_TSV")

TS=$(date -u +%s)
PAYLOAD="{\"node_id\":\"${NODE_ID}\",\"ts\":${TS},\"users\":{${USERS_JSON}}}"
SIG=$(printf '%s.%s.%s' "$NODE_ID" "$TS" "$PAYLOAD" | openssl dgst -sha256 -hmac "$REPORT_SECRET" | awk '{print $NF}')

HTTP_CODE=$(curl -sS --max-time 15 -o "$TMP_OUT" -w "%{http_code}" \
    -A "NatNet-Metrics/1.0" \
    -X POST \
    -H "Content-Type: application/json" \
    -H "X-Node-Id: ${NODE_ID}" \
    -H "X-Timestamp: ${TS}" \
    -H "X-Signature: ${SIG}" \
    --data-binary "$PAYLOAD" \
    "$REPORT_URL" 2>/dev/null || echo "000")

if [ "$HTTP_CODE" = "200" ] && grep -q '"ok":true' "$TMP_OUT" 2>/dev/null; then
    rm -f "$PENDING_FILE"
    log_msg "[OK] Reported traffic delta (HTTP 200): $PAYLOAD"
else
    mkdir -p /var/lib/sing-box
    (umask 077; cp "$TMP_TSV" "${PENDING_FILE}.tmp" && mv "${PENDING_FILE}.tmp" "$PENDING_FILE")
    log_msg "[WARN] Report failed (HTTP ${HTTP_CODE}), cached delta in $PENDING_FILE for next hour"
fi
"""

BOOT_HARDENING_SCRIPT = """#!/bin/sh
# Ensure SSH pubkey-only hardening survives container restarts or runman re-injections
if [ -s /root/.ssh/authorized_keys ]; then
    mkdir -p /etc/ssh/sshd_config.d
    rm -f /etc/ssh/sshd_config.d/00-hardening.conf /etc/ssh/sshd_config.d/*runman*.conf
    cat << 'EOF' > /etc/ssh/sshd_config.d/00-00-hardening.conf
PermitRootLogin prohibit-password
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
MaxAuthTries 3
LoginGraceTime 30
AllowAgentForwarding no
AllowTcpForwarding no
X11Forwarding no
EOF
    chmod 644 /etc/ssh/sshd_config.d/00-00-hardening.conf
    if /usr/sbin/sshd -t 2>/dev/null; then
        pid=$(cat /run/sshd.pid 2>/dev/null || pgrep -o sshd)
        [ -n "$pid" ] && kill -HUP "$pid" 2>/dev/null || true
    fi
fi
if [ -f /var/log/sing-box.log ] && [ "$(wc -c < /var/log/sing-box.log 2>/dev/null || echo 0)" -gt 524288 ]; then
    (umask 077; tail -c 204800 /var/log/sing-box.log > /var/log/sing-box.log.tmp && cat /var/log/sing-box.log.tmp > /var/log/sing-box.log; rm -f /var/log/sing-box.log.tmp; chmod 600 /var/log/sing-box.log)
fi
"""


def _get_portal_domain_pair() -> tuple[str, str]:
    root_domain = get_secret("CF_PORTAL_ROOT_DOMAIN", "example.com").strip().lstrip(".")
    portal_host = get_secret("CF_PORTAL_HOSTNAME", f"sub.{root_domain}").strip()
    return root_domain, portal_host


def get_api_headers(api_key: str) -> dict:
    return {
        "Authorization": f"Bearer {api_key}",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "Content-Type": "application/json",
    }


_PROXY_STATE = {}

PRIVATE_IP_REJECT_CIDRS = [
    "0.0.0.0/8",
    "100.64.0.0/10",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "ff00::/8",
]

WARP_GOOGLE_DOMAINS = [
    "google.com",
    "google.cn",
    "googleapis.com",
    "googleapis.cn",
    "gstatic.com",
    "gstatic.cn",
    "googleusercontent.com",
    "googlevideo.com",
    "youtube.com",
    "ytimg.com",
    "ggpht.com",
    "gvt1.com",
    "gvt2.com",
    "gvt3.com",
    "pki.goog",
    "withgoogle.com",
    "deepmind.com",
    "ai.google.dev",
    "g.co",
    "goo.gl",
    "android.com",
    "chromium.org",
    "1e100.net",
    "recaptcha.net",
]


def _private_ip_reject_rules() -> list:
    return [
        {"ip_is_private": True, "action": "reject"},
        {"ip_cidr": list(PRIVATE_IP_REJECT_CIDRS), "action": "reject"},
    ]


def _http_request(url: str, method: str = "GET", headers: dict = None, data: bytes = None, timeout: int = 15, err_prefix: str = "HTTP 请求失败"):
    return http_request_with_fallback(
        url,
        method=method,
        headers=headers,
        data=data,
        timeout=timeout,
        channel_cache=_PROXY_STATE,
        err_prefix=err_prefix,
    )


def api_call(path: str, method: str = "GET", data: dict = None, api_key: str = None) -> dict:
    key = api_key or get_secret("NARWHAL_API_KEY")
    if not key:
        raise RuntimeError("缺少 NARWHAL_API_KEY，请在 .env 中配置或使用 deploy-ssh 通用模式")
    base = get_secret("NARWHAL_API_BASE") or DEFAULT_API_BASE
    url = f"{base.rstrip('/')}/{path.lstrip('/')}"
    body = json.dumps(data).encode("utf-8") if data is not None else None
    status, reason, resp_headers, raw = _http_request(
        url,
        method=method,
        headers=get_api_headers(key),
        data=body,
        timeout=15,
        err_prefix="Narwhal API 请求失败",
    )
    if status >= 400:
        raise urllib.error.HTTPError(url, status, reason, resp_headers, io.BytesIO(raw))
    return json.loads(raw.decode("utf-8"))


def fetch_vm_info(vm_id: str, api_key: str = None) -> dict:
    res = api_call(f"/vms/{vm_id}", api_key=api_key)
    if res.get("code") == 0:
        return res.get("data", {})
    raise RuntimeError(f"API Error fetching VM: {res}")


def fetch_port_forwards(vm_id: str, api_key: str = None) -> list:
    res = api_call(f"/vms/{vm_id}/port-forwards", api_key=api_key)
    return res.get("data", []) if res.get("code") == 0 else []


def add_port_forward(vm_id: str, protocol: str, host_port: int, guest_port: int, desc: str, api_key: str = None) -> dict:
    payload = {
        "protocol": protocol.lower(),
        "host_port": int(host_port),
        "guest_port": int(guest_port),
        "description": desc,
    }
    try:
        return api_call(f"/vms/{vm_id}/port-forwards", method="POST", data=payload, api_key=api_key)
    except urllib.error.HTTPError as e:
        return {"code": e.code, "msg": e.read().decode("utf-8", errors="replace")}


def load_registry() -> dict:
    reg_path = get_registry_path()
    if os.path.exists(reg_path):
        with open(reg_path, "r", encoding="utf-8") as f:
            return json.load(f)
    return {
        "admin_key": get_secret("PORTAL_ADMIN_KEY"),
        "whitelist": {},
        "vms": {},
        "nodes": [],
    }


def save_registry(reg: dict) -> None:
    reg_path = get_registry_path()
    tmp_path = f"{reg_path}.tmp.{os.getpid()}"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(reg, f, indent=2, ensure_ascii=False)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, reg_path)
    harden_file_permissions(reg_path)


def _is_admin_label(label: str) -> bool:
    s = str(label or "")
    return ("管理员" in s) or ("admin" in s.lower())


def parse_port_spec(spec: str, max_ports: int = 16) -> list[int]:
    """Parse flexible port range/list syntax like '40101-40110' or '40101,40105,40200-40202'."""
    ports = set()
    for part in re.split(r"[,;\s]+", str(spec or "").strip()):
        if not part:
            continue
        if "-" in part or ":" in part:
            sep = "-" if "-" in part else ":"
            lo_s, hi_s = part.split(sep, 1)
            lo, hi = int(lo_s.strip()), int(hi_s.strip())
            if lo > hi:
                lo, hi = hi, lo
            for p in range(lo, min(hi + 1, lo + 200)):
                if 1 <= p <= 65535:
                    ports.add(p)
        else:
            p = int(part)
            if 1 <= p <= 65535:
                ports.add(p)
    ordered = sorted(ports)
    if len(ordered) > max_ports:
        # Evenly sample max_ports across the range so hopping covers full span without excessive inbounds
        step = len(ordered) / float(max_ports)
        ordered = sorted({ordered[min(len(ordered) - 1, int(i * step))] for i in range(max_ports)})
    return ordered


def _iter_relay_exits_for_vm(reg: dict, vm_id: str) -> list[tuple[str, dict, dict]]:
    results = []
    for pool_id, pool_cfg in (reg.get("relay_pools") or {}).items():
        if str(pool_cfg.get("entry_vm_id") or "") != str(vm_id):
            continue
        for exit_cfg in (pool_cfg.get("exits") or []):
            if exit_cfg.get("key") and exit_cfg.get("outbound_tag"):
                results.append((pool_id, pool_cfg, exit_cfg))
    return results


def _build_relay_outbound(exit_cfg: dict) -> dict:
    proto = str(exit_cfg.get("type") or "vless").lower()
    if proto == "hysteria2":
        tls_cfg = {
            "enabled": True,
            "server_name": exit_cfg.get("sni") or "www.microsoft.com",
            "insecure": bool(exit_cfg.get("insecure", True)),
        }
        ob = {
            "type": "hysteria2",
            "tag": exit_cfg["outbound_tag"],
            "server": exit_cfg["server"],
            "server_port": int(exit_cfg["port"]),
            "password": exit_cfg.get("password") or exit_cfg.get("uuid") or "",
            "domain_resolver": {"server": "dns-local", "strategy": "ipv4_only"},
            "tls": tls_cfg,
        }
        up_mbps = int(exit_cfg.get("up_mbps") or 0)
        down_mbps = int(exit_cfg.get("down_mbps") or 0)
        if up_mbps > 0 and down_mbps > 0:
            ob["up_mbps"] = up_mbps
            ob["down_mbps"] = down_mbps
        return ob

    ob = {
        "type": "vless",
        "tag": exit_cfg["outbound_tag"],
        "server": exit_cfg["server"],
        "server_port": int(exit_cfg["port"]),
        "uuid": exit_cfg["uuid"],
        "network": exit_cfg.get("network") or "tcp",
        "packet_encoding": "xudp",
        "tcp_keep_alive_interval": "15s",
        "domain_resolver": {"server": "dns-local", "strategy": "ipv4_only"},
        "tls": {
            "enabled": True,
            "server_name": exit_cfg.get("sni") or "www.microsoft.com",
            "utls": {"enabled": True, "fingerprint": exit_cfg.get("fp") or "chrome"},
            "reality": {
                "enabled": True,
                "public_key": exit_cfg["pbk"],
                "short_id": exit_cfg.get("sid") or "",
            },
        },
    }
    if exit_cfg.get("flow"):
        ob["flow"] = exit_cfg["flow"]
    return ob


def _build_vm_singbox_config(
    hy2_users: list,
    vless_users: list,
    stat_users: list,
    srv_mbps: int,
    hy2_sni: str,
    cert_path: str,
    key_path: str,
    need_vless: bool = False,
    container_port: int = DEFAULT_CONTAINER_PORT,
    vless_sni: str = DEFAULT_SNI,
    vless_priv_key: str = "",
    vless_short_id: str = "",
    warp_ep: dict = None,
    warp_user_uuid: str = "",
    relay_routes: list = None,
    hy2_listen_ports: list[int] = None,
) -> dict:
    """Build unified server-side sing-box config supporting single-port DNAT or multi-port 1:1 NAT."""
    inbounds = []
    inbound_tags = []
    if need_vless:
        inbound_tags.append("vless-in")
        inbounds.append({
            "type": "vless",
            "tag": "vless-in",
            "listen": "::",
            "listen_port": int(container_port),
            "tcp_fast_open": True,
            "tcp_keep_alive_interval": "15s",
            "users": vless_users,
            "tls": {
                "enabled": True,
                "server_name": vless_sni,
                "reality": {
                    "enabled": True,
                    "handshake": {"server": vless_sni, "server_port": 443},
                    "private_key": vless_priv_key,
                    "short_id": [vless_short_id],
                },
            },
        })

    eff_hy2_ports = sorted({int(p) for p in (hy2_listen_ports or [DEFAULT_HY2_PORT])})
    for idx, lport in enumerate(eff_hy2_ports):
        tag = "hy2-in" if len(eff_hy2_ports) == 1 else f"hy2-in-{idx}"
        inbound_tags.append(tag)
        inbounds.append({
            "type": "hysteria2",
            "tag": tag,
            "listen": "::",
            "listen_port": lport,
            "up_mbps": srv_mbps,
            "down_mbps": srv_mbps,
            "users": hy2_users,
            "tls": {
                "enabled": True,
                "server_name": hy2_sni or DEFAULT_HY2_SNI,
                "certificate_path": cert_path,
                "key_path": key_path,
            },
            "masquerade": f"https://{hy2_sni or DEFAULT_HY2_SNI}",
        })

    outbounds = [{"type": "direct", "tag": "direct"}]
    relay_rules = []
    for exit_cfg, v_uids in (relay_routes or []):
        outbounds.append(_build_relay_outbound(exit_cfg))
        relay_rules.append({"auth_user": v_uids, "outbound": exit_cfg["outbound_tag"]})

    route_cfg = {
        "default_domain_resolver": {"server": "dns-local", "strategy": "ipv4_only"}
    }
    dns_cfg = {"servers": [{"type": "local", "tag": "dns-local"}], "strategy": "ipv4_only"}
    rules = [*_private_ip_reject_rules(), *relay_rules]

    if need_vless and warp_ep and warp_user_uuid:
        dns_cfg = {
            "servers": [
                {"type": "local", "tag": "dns-local"},
                {"type": "udp", "tag": "dns-warp", "server": "1.1.1.1", "detour": "warp-ep"},
            ],
            "final": "dns-local",
        }
        rules.extend([
            {"auth_user": ["warp-user"], "action": "sniff", "timeout": "1s"},
            {"auth_user": ["warp-user"], "domain_suffix": list(WARP_GOOGLE_DOMAINS), "action": "resolve", "server": "dns-warp", "strategy": "ipv6_only"},
            {"auth_user": ["warp-user"], "action": "resolve", "server": "dns-warp", "strategy": "prefer_ipv6"},
            {"auth_user": ["warp-user"], "ip_is_private": True, "action": "reject"},
            {"auth_user": ["warp-user"], "ip_cidr": list(PRIVATE_IP_REJECT_CIDRS), "action": "reject"},
            {"auth_user": ["warp-user"], "outbound": "warp-ep"},
        ])

    rules.extend([
        {"action": "resolve", "server": "dns-local", "strategy": "ipv4_only"},
        *_private_ip_reject_rules(),
        {"ip_cidr": ["::/0"], "action": "reject"},
    ])
    route_cfg["rules"] = rules

    config = {
        "log": {"level": "warn", "timestamp": True, "output": "/var/log/sing-box.log"},
        "experimental": {
            "v2ray_api": {
                "listen": V2RAY_API_LISTEN,
                "stats": {
                    "enabled": True,
                    "inbounds": inbound_tags,
                    "users": stat_users,
                },
            }
        },
        "dns": dns_cfg,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route_cfg,
    }
    if need_vless and warp_ep and warp_user_uuid:
        config["endpoints"] = [warp_ep]
    return config


def ensure_account_credentials(reg: dict, rotate_non_admin_vm: str = None, rotate_all_vm: str = None) -> dict:
    whitelist = reg.get("whitelist") or {}
    vms = reg.get("vms") or {}
    old_accounts = reg.get("accounts") or {}
    new_accounts = {}

    used_uids = set()
    for tk, label in whitelist.items():
        if _is_admin_label(label):
            used_uids.add("u_admin")
        elif tk in old_accounts and old_accounts[tk].get("uid"):
            used_uids.add(str(old_accounts[tk]["uid"]))

    next_idx = 1
    ordered_tokens = sorted(whitelist.keys(), key=lambda t: (0 if _is_admin_label(whitelist[t]) else 1))
    for tk in ordered_tokens:
        label = whitelist[tk]
        is_admin = _is_admin_label(label)
        prev = old_accounts.get(tk) or {}
        if is_admin:
            uid = "u_admin"
        elif prev.get("uid"):
            uid = str(prev["uid"])
        else:
            while f"u_{next_idx}" in used_uids:
                next_idx += 1
            uid = f"u_{next_idx}"
            used_uids.add(uid)
            next_idx += 1

        prev_hy2 = prev.get("hy2_pwds") or {}
        prev_vless = prev.get("vless_uuids") or {}
        hy2_pwds = {}
        vless_uuids = {}

        for vid, vinfo in vms.items():
            if vinfo.get("hy2_pwd"):
                if is_admin:
                    hy2_pwds[vid] = vinfo["hy2_pwd"]
                elif rotate_all_vm == vid or rotate_non_admin_vm == vid or not prev_hy2.get(vid):
                    hy2_pwds[vid] = secrets.token_urlsafe(18)
                else:
                    hy2_pwds[vid] = prev_hy2[vid]

            if vinfo.get("vless_uuid"):
                if is_admin:
                    vless_uuids[vid] = vinfo["vless_uuid"]
                elif rotate_all_vm == vid or rotate_non_admin_vm == vid or not prev_vless.get(vid):
                    vless_uuids[vid] = str(uuid.uuid4())
                else:
                    vless_uuids[vid] = prev_vless[vid]

        for vid in vms:
            if not (vms[vid] or {}).get("hy2_pwd"):
                continue
            for _, _, exit_cfg in _iter_relay_exits_for_vm(reg, vid):
                cred_key = f"{vid}:{exit_cfg['key']}"
                should_rotate = (rotate_all_vm == vid) or (rotate_non_admin_vm == vid and not is_admin)
                if should_rotate or not prev_hy2.get(cred_key):
                    hy2_pwds[cred_key] = secrets.token_urlsafe(18)
                else:
                    hy2_pwds[cred_key] = prev_hy2[cred_key]

        new_accounts[tk] = {
            "uid": uid,
            "label": label,
            "hy2_pwds": hy2_pwds,
            "vless_uuids": vless_uuids,
        }

    reg["accounts"] = new_accounts
    return new_accounts


def _build_vm_users_lists(reg: dict, vm_id: str, fallback_hy2_pwd: str, fallback_vless_uuid: str = "", warp_user_uuid: str = ""):
    accounts = reg.get("accounts") or {}
    hy2_users = []
    vless_users = []
    stat_users = []
    relay_exits = _iter_relay_exits_for_vm(reg, vm_id)
    relay_auth_map = {}

    if accounts:
        for _, acc in accounts.items():
            uid = acc.get("uid")
            if not uid:
                continue
            hpwd = (acc.get("hy2_pwds") or {}).get(vm_id)
            if not hpwd and uid == "u_admin":
                hpwd = fallback_hy2_pwd
            if hpwd:
                hy2_users.append({"name": uid, "password": hpwd})
                if uid not in stat_users:
                    stat_users.append(uid)
            for _, _, exit_cfg in relay_exits:
                ek = exit_cfg["key"]
                cred_key = f"{vm_id}:{ek}"
                epwd = (acc.get("hy2_pwds") or {}).get(cred_key)
                if epwd:
                    v_uid = f"{uid}.{ek}"
                    hy2_users.append({"name": v_uid, "password": epwd})
                    if v_uid not in stat_users:
                        stat_users.append(v_uid)
                    relay_auth_map.setdefault(ek, []).append(v_uid)
            if fallback_vless_uuid:
                vu = (acc.get("vless_uuids") or {}).get(vm_id)
                if not vu and uid == "u_admin":
                    vu = fallback_vless_uuid
                if vu:
                    vless_users.append({"name": uid, "uuid": vu})
                    if uid not in stat_users:
                        stat_users.append(uid)

    if not hy2_users:
        hy2_users = [{"name": "u_admin", "password": fallback_hy2_pwd}]
        stat_users.append("u_admin")
    if fallback_vless_uuid and not vless_users:
        vless_users = [{"name": "u_admin", "uuid": fallback_vless_uuid}]
        if "u_admin" not in stat_users:
            stat_users.append("u_admin")
    if warp_user_uuid:
        vless_users.append({"name": "warp-user", "uuid": warp_user_uuid})
        if "warp-user" not in stat_users:
            stat_users.append("warp-user")

    relay_routes = []
    for _, _, exit_cfg in relay_exits:
        v_uids = relay_auth_map.get(exit_cfg["key"]) or []
        if v_uids:
            relay_routes.append((exit_cfg, v_uids))

    return hy2_users, vless_users, stat_users, relay_routes


def _ensure_local_singbox_lite_binary(arch: str = "amd64", version: str = None) -> tuple[str, str]:
    """Download & SHA-256 verify minimal static sing-box-lite binary (supports public Releases without GH_TOKEN)."""
    eff_ver = version or get_secret("SINGBOX_LITE_VERSION") or DEFAULT_SINGBOX_LITE_VERSION
    eff_repo = get_secret("SINGBOX_LITE_REPO") or DEFAULT_SINGBOX_LITE_REPO
    norm_arch = "arm64" if arch in ("aarch64", "arm64") else "amd64"
    tar_name = f"sing-box-linux-{norm_arch}.tar.gz"
    bin_key = f"sing-box-linux-{norm_arch}"

    cache_dir = os.path.join(SINGBOX_CACHE_ROOT, eff_ver, norm_arch)
    bin_path = os.path.join(cache_dir, "sing-box")
    sums_path = os.path.join(cache_dir, "SHA256SUMS.txt")

    def _parse_sums(path: str) -> dict:
        out = {}
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    parts = line.strip().split()
                    if len(parts) >= 2:
                        out[parts[1].lstrip("*")] = parts[0].lower()
        return out

    if os.path.exists(bin_path) and os.path.exists(sums_path):
        sums = _parse_sums(sums_path)
        expected = sums.get(bin_key) or sums.get("sing-box")
        if expected:
            actual = hashlib.sha256(open(bin_path, "rb").read()).hexdigest().lower()
            if actual == expected:
                return bin_path, actual

    os.makedirs(cache_dir, exist_ok=True)
    gh_token = get_secret("GH_TOKEN") or get_secret("GITHUB_TOKEN")

    downloaded_direct = False
    if not gh_token:
        # Public repository fast-path: zero GitHub token required!
        direct_base = f"https://github.com/{eff_repo}/releases/download/{eff_ver}"
        try:
            for fname in ("SHA256SUMS.txt", tar_name):
                code, _, _, raw = http_request_with_fallback(
                    f"{direct_base}/{fname}",
                    headers={"User-Agent": "Sharizilla-NatNet/1.0"},
                    timeout=90,
                    include_env=True,
                    channel_cache=_PROXY_STATE,
                    err_prefix=f"公开下载 {fname} 失败",
                )
                if code != 200:
                    raise RuntimeError(f"HTTP {code}")
                with open(os.path.join(cache_dir, fname), "wb") as f:
                    f.write(raw)
            downloaded_direct = True
        except Exception:
            downloaded_direct = False

    if not downloaded_direct:
        gh_headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "Sharizilla-NatNet/1.0",
        }
        if gh_token:
            gh_headers["Authorization"] = f"Bearer {gh_token}"
        rel_url = f"https://api.github.com/repos/{eff_repo}/releases/tags/{eff_ver}"
        code, _, _, raw = http_request_with_fallback(
            rel_url,
            headers=gh_headers,
            timeout=30,
            include_env=True,
            channel_cache=_PROXY_STATE,
            err_prefix="查询 sing-box-lite Release 失败",
        )
        if code != 200:
            raise RuntimeError(
                f"无法从 {eff_repo} 获取预编译 sing-box-lite ({eff_ver}, HTTP {code})。\n"
                f"解决方式: 请在你的 GitHub 仓库 Actions 页面手动触发一次 'Build Minimal Server sing-box' 工作流编译 Release，"
                f"或在 .env 中设置 SINGBOX_LITE_REPO (私有库需配 GH_TOKEN)。"
            )
        rel = json.loads(raw.decode("utf-8"))
        assets = {a["name"]: a["url"] for a in (rel.get("assets") or [])}
        dl_headers = dict(gh_headers)
        dl_headers["Accept"] = "application/octet-stream"
        for fname in ("SHA256SUMS.txt", tar_name):
            if fname not in assets:
                raise RuntimeError(f"Release {eff_ver} 缺少制品: {fname}")
            ac, _, _, araw = http_request_with_fallback(
                assets[fname],
                headers=dl_headers,
                timeout=90,
                include_env=True,
                channel_cache=_PROXY_STATE,
                err_prefix=f"下载 {fname} 失败",
            )
            if ac != 200:
                raise RuntimeError(f"下载 {fname} 失败: HTTP {ac}")
            with open(os.path.join(cache_dir, fname), "wb") as f:
                f.write(araw)

    sums = _parse_sums(sums_path)
    tar_path = os.path.join(cache_dir, tar_name)
    tar_sha = hashlib.sha256(open(tar_path, "rb").read()).hexdigest().lower()
    if sums.get(tar_name) and tar_sha != sums.get(tar_name):
        raise RuntimeError(f"{tar_name} SHA-256 校验失败！")
    with tarfile.open(tar_path, "r:gz") as tf:
        member = next((m for m in tf.getmembers() if os.path.basename(m.name) == "sing-box"), None)
        if not member:
            raise RuntimeError(f"{tar_name} 内未找到 sing-box 可执行文件")
        with tf.extractfile(member) as src_f, open(bin_path, "wb") as dst_f:
            dst_f.write(src_f.read())
    bin_sha = hashlib.sha256(open(bin_path, "rb").read()).hexdigest().lower()
    expected_bin_sha = sums.get(bin_key) or sums.get("sing-box")
    if expected_bin_sha and bin_sha != expected_bin_sha:
        raise RuntimeError("sing-box 二进制 SHA-256 校验失败！")
    return bin_path, bin_sha


def _detect_remote_env(ssh: paramiko.SSHClient) -> tuple[str, str, int]:
    """Detect remote (init_system: 'openrc'|'systemd', cpu_arch, ram_mb)."""
    _, out, _ = _ssh_exec(
        ssh,
        "ARCH=$(uname -m 2>/dev/null || echo x86_64); "
        "INIT='systemd'; [ -f /etc/alpine-release ] && INIT='openrc'; "
        "MEM_KB=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo 131072); "
        'echo "$INIT|$ARCH|$MEM_KB"',
    )
    parts = (out or "openrc|x86_64|131072").splitlines()[-1].split("|")
    init_sys = parts[0].strip() if len(parts) > 0 else "openrc"
    arch = parts[1].strip() if len(parts) > 1 else "x86_64"
    try:
        ram_mb = max(64, int(int(parts[2].strip()) / 1024))
    except Exception:
        ram_mb = 128
    return init_sys, arch, ram_mb


def _compute_gomemlimit_mib(ram_mb: int) -> int:
    gomem_mib = max(64, min(384, int(ram_mb * 0.75)))
    if ram_mb <= 100:
        gomem_mib = 72
    elif ram_mb <= 135:
        gomem_mib = 100
    return gomem_mib


def _configure_singbox_gomemlimit(ssh: paramiko.SSHClient, ram_mb: int, init_sys: str = "openrc") -> int:
    gomem_mib = _compute_gomemlimit_mib(ram_mb)
    if init_sys == "openrc":
        conf_content = (
            "# /etc/conf.d/sing-box\n"
            f'export GOMEMLIMIT="{gomem_mib}MiB"\n'
            f'supervise_daemon_args="-e GOMEMLIMIT={gomem_mib}MiB"\n'
        )
        sftp = ssh.open_sftp()
        try:
            with sftp.open("/etc/conf.d/sing-box", "w") as cf:
                cf.write(conf_content)
        finally:
            sftp.close()
    print(f"  -> 已配置无感防 OOM 软气囊: GOMEMLIMIT={gomem_mib}MiB (容器规格 {ram_mb}MB, {init_sys})")
    return gomem_mib


def _install_singbox_lite_and_reporter(
    ssh: paramiko.SSHClient,
    vm_id: str,
    node_label: str,
    ram_mb: int,
    use_15min: bool = False,
    init_sys: str = "openrc",
    arch: str = "x86_64",
) -> None:
    local_bin, expected_sha = _ensure_local_singbox_lite_binary(arch=arch)

    if init_sys == "openrc":
        prep_sh = """
set -e
apk update >/dev/null
apk del vim vim-common xxd jq wget sing-box sing-box-openrc >/dev/null 2>&1 || true
apk add curl openssl ca-certificates >/dev/null
rm -rf /var/cache/apk/*
mkdir -p /usr/local/bin /etc/sing-box /var/lib/sing-box /etc/periodic/15min /etc/periodic/hourly /etc/periodic/daily
chmod 700 /etc/sing-box /var/lib/sing-box
"""
    else:
        prep_sh = """
set -e
if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    if ! command -v curl >/dev/null 2>&1 || ! command -v openssl >/dev/null 2>&1 || ! command -v crontab >/dev/null 2>&1; then
        apt-get update -qq >/dev/null && apt-get install -y -qq curl openssl ca-certificates cron >/dev/null
    fi
fi
mkdir -p /usr/local/bin /etc/sing-box /var/lib/sing-box /etc/cron.d /etc/cron.daily
chmod 700 /etc/sing-box /var/lib/sing-box
"""
    rc_prep, out_prep, err_prep = _ssh_exec(ssh, prep_sh, timeout=120)
    if rc_prep != 0:
        raise RuntimeError(f"远端基础依赖整理失败 (rc={rc_prep}): {out_prep} {err_prep}")

    _, remote_sha_out, _ = _ssh_exec(ssh, "sha256sum /usr/local/bin/sing-box 2>/dev/null | awk '{print $1}' || true")
    eff_ver = get_secret("SINGBOX_LITE_VERSION") or DEFAULT_SINGBOX_LITE_VERSION
    if remote_sha_out.strip().lower() != expected_sha:
        print(f"  -> 上传瘦身版 sing-box {eff_ver} ({os.path.getsize(local_bin)/1048576:.1f} MB) 至 /usr/local/bin/sing-box ...")
        sftp = ssh.open_sftp()
        try:
            sftp.put(local_bin, "/usr/local/bin/sing-box.new")
        finally:
            sftp.close()
        verify_sh = (
            f"set -e; chmod 755 /usr/local/bin/sing-box.new; "
            f"ACTUAL=$(sha256sum /usr/local/bin/sing-box.new | awk '{{print $1}}'); "
            f'[ "$ACTUAL" = "{expected_sha}" ] || {{ rm -f /usr/local/bin/sing-box.new; echo "SHA256 mismatch"; exit 1; }}; '
            f"/usr/local/bin/sing-box.new version | grep -q 'with_v2ray_api' || {{ rm -f /usr/local/bin/sing-box.new; echo 'missing with_v2ray_api'; exit 1; }}; "
            f"mv /usr/local/bin/sing-box.new /usr/local/bin/sing-box; "
            f"/usr/local/bin/sing-box version | head -n 1"
        )
        rc_v, out_v, err_v = _ssh_exec(ssh, verify_sh, timeout=30)
        if rc_v != 0:
            raise RuntimeError(f"远端瘦身 sing-box 校验失败: {out_v} {err_v}")
        print(f"  -> 已原子安装校验通过: {out_v}")
    else:
        print(f"  -> 远端 /usr/local/bin/sing-box 已是目标校验版本 ({expected_sha[:12]}...)，跳过上传")

    gomem_mib = _configure_singbox_gomemlimit(ssh, ram_mb, init_sys=init_sys)
    report_secret = get_secret("PORTAL_REPORT_SECRET")
    if not report_secret:
        raise RuntimeError("缺少 PORTAL_REPORT_SECRET，请先运行 `python natnet.py init` 自动生成")
    _, portal_host = _get_portal_domain_pair()
    short_id = vm_id[:8]
    env_body = (
        f'REPORT_URL="https://{portal_host}/api/metrics"\n'
        f'NODE_ID="{short_id}"\n'
        f'NODE_LABEL="{node_label}"\n'
        f'REPORT_SECRET="{report_secret}"\n'
    )

    sftp = ssh.open_sftp()
    try:
        with sftp.open("/usr/local/bin/report-traffic.sh", "w") as f:
            f.write(REPORT_TRAFFIC_SCRIPT)
        with sftp.open("/etc/sing-box/report.env", "w") as f:
            f.write(env_body)
        if init_sys == "openrc":
            with sftp.open("/etc/init.d/sing-box", "w") as f:
                f.write(OPENRC_SINGBOX_INIT)
            active_hook = "/etc/periodic/15min/report-traffic" if use_15min else "/etc/periodic/hourly/report-traffic"
            stale_hook = "/etc/periodic/hourly/report-traffic" if use_15min else "/etc/periodic/15min/report-traffic"
            with sftp.open(active_hook, "w") as f:
                f.write("#!/bin/sh\nexec /usr/local/bin/report-traffic.sh --quiet\n")
        else:
            unit_text = SYSTEMD_SINGBOX_UNIT.replace("__GOMEMLIMIT__", f"{gomem_mib}MiB")
            with sftp.open("/etc/systemd/system/sing-box.service", "w") as f:
                f.write(unit_text)
            cron_expr = "*/15 * * * *" if use_15min else "3 * * * *"
            with sftp.open("/etc/cron.d/natnet-report-traffic", "w") as f:
                f.write(f"SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n{cron_expr} root /usr/local/bin/report-traffic.sh --quiet >/dev/null 2>&1\n")
    finally:
        sftp.close()

    if init_sys == "openrc":
        fin_cmd = (
            f"chmod 755 /etc/init.d/sing-box /usr/local/bin/report-traffic.sh {active_hook} && "
            f"chmod 600 /etc/sing-box/report.env && rm -f {stale_hook} && sh -n /usr/local/bin/report-traffic.sh"
        )
    else:
        fin_cmd = (
            "chmod 755 /usr/local/bin/report-traffic.sh && "
            "chmod 644 /etc/systemd/system/sing-box.service /etc/cron.d/natnet-report-traffic && "
            "chmod 600 /etc/sing-box/report.env && systemctl daemon-reload && sh -n /usr/local/bin/report-traffic.sh"
        )
    rc_fin, out_fin, err_fin = _ssh_exec(ssh, fin_cmd)
    if rc_fin != 0:
        raise RuntimeError(f"安装服务或流量上报脚本失败: {out_fin} {err_fin}")
    freq_label = "15 分钟" if use_15min else "1 小时"
    print(f"  -> 已部署 {freq_label} 零常驻流量上报器 (空闲自动跳过，0 额外常驻内存)")


def _apply_and_restart_remote_singbox(ssh: paramiko.SSHClient, config: dict, init_sys: str = "openrc") -> None:
    sftp = ssh.open_sftp()
    try:
        with sftp.open("/etc/sing-box/config.json.new", "w") as f:
            f.write(json.dumps(config, indent=2) + "\n")
    finally:
        sftp.close()

    rc, chk_out, chk_err = _ssh_exec(
        ssh, "chmod 600 /etc/sing-box/config.json.new && /usr/local/bin/sing-box check -c /etc/sing-box/config.json.new"
    )
    if rc != 0:
        _ssh_exec(ssh, "rm -f /etc/sing-box/config.json.new")
        raise RuntimeError(f"服务端 sing-box check 失败: {chk_out} {chk_err}")

    log_trim_script = (
        "#!/bin/sh\numask 077\n"
        'if [ -f /var/log/sing-box.log ] && [ "$(wc -c < /var/log/sing-box.log 2>/dev/null || echo 0)" -gt 524288 ]; then '
        "tail -c 204800 /var/log/sing-box.log > /var/log/sing-box.log.tmp && "
        "cat /var/log/sing-box.log.tmp > /var/log/sing-box.log; rm -f /var/log/sing-box.log.tmp; chmod 600 /var/log/sing-box.log; fi\n"
    )
    if init_sys == "openrc":
        restart_cmd = (
            "if [ -x /usr/local/bin/report-traffic.sh ]; then /usr/local/bin/report-traffic.sh --quiet >/dev/null 2>&1 || true; fi && "
            "mv /etc/sing-box/config.json.new /etc/sing-box/config.json && "
            "rm -f /etc/sing-box/hy2.crt /etc/sing-box/hy2.key && "
            "touch /var/log/sing-box.log && chmod 600 /var/log/sing-box.log && "
            f"if [ -d /etc/periodic/daily ]; then printf '{log_trim_script}' > /etc/periodic/daily/trim-singbox-log && chmod 755 /etc/periodic/daily/trim-singbox-log; fi && "
            "chmod 700 /etc/sing-box && chmod 600 /etc/sing-box/* && "
            "rc-update add crond default >/dev/null 2>&1 || true && "
            "rc-service crond start >/dev/null 2>&1 || true && "
            "rc-update add sing-box default >/dev/null 2>&1 || true && "
            "nohup sh -c 'sleep 1; rc-service sing-box stop >/dev/null 2>&1 || true; pkill -x sing-box >/dev/null 2>&1 || true; sleep 1; rc-service sing-box zap >/dev/null 2>&1 || true; rc-service sing-box start' >/dev/null 2>&1 </dev/null &"
        )
    else:
        restart_cmd = (
            "if [ -x /usr/local/bin/report-traffic.sh ]; then /usr/local/bin/report-traffic.sh --quiet >/dev/null 2>&1 || true; fi && "
            "mv /etc/sing-box/config.json.new /etc/sing-box/config.json && "
            "touch /var/log/sing-box.log && chmod 600 /var/log/sing-box.log && "
            f"if [ -d /etc/cron.daily ]; then printf '{log_trim_script}' > /etc/cron.daily/trim-singbox-log && chmod 755 /etc/cron.daily/trim-singbox-log; fi && "
            "chmod 700 /etc/sing-box && chmod 600 /etc/sing-box/* && "
            "systemctl enable cron >/dev/null 2>&1 || systemctl enable crond >/dev/null 2>&1 || true && "
            "systemctl start cron >/dev/null 2>&1 || systemctl start crond >/dev/null 2>&1 || true && "
            "systemctl enable sing-box >/dev/null 2>&1 || true && "
            "nohup sh -c 'sleep 1; systemctl restart sing-box' >/dev/null 2>&1 </dev/null &"
        )
    _ssh_exec(ssh, restart_cmd)


def sync_to_portal(reg: dict = None) -> bool:
    sys.path.insert(0, SCRIPT_DIR)
    from update_worker_portal import (
        update_portal,
        _build_vms_meta_from_registry,
        _build_relay_pools_meta_from_registry,
    )
    if reg is None:
        reg = load_registry()
    ensure_account_credentials(reg)
    save_registry(reg)
    return update_portal(
        nodes=reg.get("nodes", []),
        whitelist_map=reg.get("whitelist"),
        admin_key=reg.get("admin_key") or get_secret("PORTAL_ADMIN_KEY"),
        accounts_map=reg.get("accounts"),
        vms_meta=_build_vms_meta_from_registry(reg),
        relay_pools_meta=_build_relay_pools_meta_from_registry(reg),
        report_secret=get_secret("PORTAL_REPORT_SECRET"),
    )


class _TofuHostKeyPolicy(paramiko.MissingHostKeyPolicy):
    def missing_host_key(self, client, hostname, key):
        client._host_keys.add(hostname, key.get_name(), key)
        if client._host_keys_filename:
            try:
                client.save_host_keys(client._host_keys_filename)
            except Exception:
                pass


def _new_ssh_client() -> paramiko.SSHClient:
    ssh = paramiko.SSHClient()
    os.makedirs(os.path.dirname(DEFAULT_KNOWN_HOSTS), exist_ok=True)
    if os.path.exists(DEFAULT_KNOWN_HOSTS):
        try:
            ssh.load_host_keys(DEFAULT_KNOWN_HOSTS)
        except Exception:
            pass
    ssh._host_keys_filename = DEFAULT_KNOWN_HOSTS
    ssh.set_missing_host_key_policy(_TofuHostKeyPolicy())
    return ssh


def _load_private_key_any(key_path: str):
    for kcls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return kcls.from_private_key_file(key_path)
        except Exception:
            continue
    raise ValueError(f"无法解析 SSH 私钥: {key_path}")


def connect_ssh(
    host: str,
    port: int,
    fallback_password: str = None,
    username: str = "root",
    ssh_key_path: str = None,
) -> paramiko.SSHClient:
    key_err = None
    pw_err = None
    candidate_keys = [os.path.expanduser(ssh_key_path)] if ssh_key_path else [
        DEFAULT_SSH_KEY,
        os.path.expanduser(r"~/.ssh/id_rsa"),
    ]
    existing_key = next((p for p in candidate_keys if p and os.path.exists(p)), None)
    if existing_key:
        ssh = _new_ssh_client()
        try:
            pkey = _load_private_key_any(existing_key)
            ssh.connect(host, port=int(port), username=username, pkey=pkey, allow_agent=False, look_for_keys=False, timeout=12)
            return ssh
        except Exception as e:
            key_err = e
            try:
                ssh.close()
            except Exception:
                pass
    else:
        key_err = FileNotFoundError(f"未找到本地 SSH 私钥 ({DEFAULT_SSH_KEY})")

    if fallback_password:
        ssh = _new_ssh_client()
        try:
            ssh.connect(host, port=int(port), username=username, password=fallback_password, allow_agent=False, look_for_keys=False, timeout=12)
            return ssh
        except Exception as e:
            pw_err = e
            try:
                ssh.close()
            except Exception:
                pass

    err_details = "; ".join(f"{lbl}={err}" for lbl, err in (("key", key_err), ("password", pw_err)) if err is not None)
    hairpin_hint = ""
    if any(k in err_details.lower() for k in ("error reading ssh protocol banner", "eoferror", "banner", "timed out")):
        hairpin_hint = "（若本机开启了 TUN 且正选中该目标节点，可能触发 NAT Hairpin 自环，请先切换其他节点或暂时关闭 TUN 后重试）"
    raise RuntimeError(f"无法连接 SSH {username}@{host}:{port} [{err_details}]{hairpin_hint}")


def _ssh_exec(ssh: paramiko.SSHClient, cmd: str, timeout: int = 30):
    stdin, stdout, stderr = ssh.exec_command(cmd, timeout=timeout)
    rc = stdout.channel.recv_exit_status()
    return rc, stdout.read().decode("utf-8", errors="replace").strip(), stderr.read().decode("utf-8", errors="replace").strip()


def harden_ssh_access(ssh: paramiko.SSHClient, pubkey_path: str = None, init_sys: str = "openrc") -> None:
    candidates = [os.path.expanduser(pubkey_path)] if pubkey_path else [
        DEFAULT_SSH_PUBKEY,
        os.path.expanduser(r"~/.ssh/id_rsa.pub"),
    ]
    eff_pub = next((p for p in candidates if p and os.path.exists(p)), None)
    if eff_pub:
        with open(eff_pub, "r", encoding="utf-8") as f:
            pubkey = f.read().strip()
        if pubkey:
            sftp = ssh.open_sftp()
            try:
                _ssh_exec(ssh, "mkdir -p /root/.ssh && chmod 700 /root/.ssh && touch /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys")
                with sftp.open("/root/.ssh/authorized_keys", "r") as rf:
                    existing_keys = [line.strip() for line in rf.read().decode("utf-8", errors="replace").splitlines() if line.strip()]
                if pubkey not in existing_keys:
                    existing_keys.append(pubkey)
                    with sftp.open("/root/.ssh/authorized_keys", "w") as wf:
                        wf.write("\n".join(existing_keys) + "\n")
                    _ssh_exec(ssh, "chmod 600 /root/.ssh/authorized_keys")
                    print(f"  -> 已注入本地 SSH 公钥 ({os.path.basename(eff_pub)}) 至 /root/.ssh/authorized_keys")
            finally:
                sftp.close()

    rc, _, _ = _ssh_exec(ssh, "test -s /root/.ssh/authorized_keys")
    if rc != 0:
        print("  -> [Warning] 远端 /root/.ssh/authorized_keys 为空，保留密码登录以防失联 (建议本机执行 ssh-keygen -t ed25519 生成密钥)")
        return

    if init_sys == "openrc":
        sftp = ssh.open_sftp()
        try:
            _ssh_exec(ssh, "mkdir -p /etc/local.d /etc/ssh/sshd_config.d")
            with sftp.open("/etc/local.d/00-ssh-hardening.start", "w") as bf:
                bf.write(BOOT_HARDENING_SCRIPT)
        finally:
            sftp.close()
        cmd = (
            "chmod 755 /etc/local.d/00-ssh-hardening.start && "
            "rc-update add local default >/dev/null 2>&1 || true && "
            "rc-service local restart >/dev/null 2>&1 || /etc/local.d/00-ssh-hardening.start && "
            "/usr/sbin/sshd -t"
        )
        rc, out, err = _ssh_exec(ssh, cmd)
        if rc == 0:
            print("  -> 已完成 sshd 公钥加固与 OpenRC 开机持久化自愈")


def _detect_small_udp_buffer(ssh: paramiko.SSHClient) -> int:
    _, out, _ = _ssh_exec(ssh, "cat /proc/sys/net/core/rmem_max /proc/sys/net/core/wmem_max 2>/dev/null || true")
    vals = [int(line.strip()) for line in out.splitlines() if line.strip().isdigit()]
    return min(vals) if vals else 0


def _ensure_hy2_udp_ports(vm_id: str, existing_pfs: list, api_key: str) -> list:
    udp_ports = sorted({int(p["host_port"]) for p in existing_pfs if p.get("protocol") == "udp" and p.get("guest_port") == DEFAULT_HY2_PORT})
    for lo, hi in HY2_PORT_BANDS:
        if len(udp_ports) >= 10:
            break
        if any(lo <= p <= hi for p in udp_ports):
            continue
        candidates = [random.randint(lo, hi) for _ in range(10)]
        for cand in candidates:
            if cand in udp_ports:
                continue
            res = add_port_forward(vm_id, "udp", cand, DEFAULT_HY2_PORT, f"hy2-hop-{cand}", api_key)
            if res.get("code") == 0:
                udp_ports.append(cand)
                print(f"  -> 新增离散 UDP 跳跃端口成功: {cand} -> {DEFAULT_HY2_PORT}")
                break
    udp_ports.sort()
    return udp_ports


def _mask_secret(val: str, head: int = 4, tail: int = 2) -> str:
    s = str(val or "")
    if not s:
        return ""
    if len(s) <= head + tail:
        return "***"
    return f"{s[:head]}****{s[-tail:]}"


def format_node_link(n: dict, mask_secrets: bool = True) -> str:
    if n.get("detour"):
        return f"[仅限 Sing-box / Clash / Shadowrocket 订阅生效] detour -> {n['detour']} (落地 {n['server']}:{n['port']})"
    if n.get("type") == "hysteria2":
        mport = f"mport={n['ports']}&" if n.get("ports") else ""
        cert_fp = n.get("cert_sha256")
        pin_clause = f"insecure=0&pinSHA256={cert_fp}" if cert_fp else "insecure=1"
        pwd_disp = _mask_secret(n.get("password", ""), 4, 2) if mask_secrets else n["password"]
        return f"hysteria2://{pwd_disp}@{n['server']}:{n['port']}?{mport}{pin_clause}&sni={n.get('sni', 'bing.com')}#{urllib.parse.quote(n['title'])}"
    uuid_disp = _mask_secret(n.get("uuid", ""), 4, 4) if mask_secrets else n["uuid"]
    link = (
        f"vless://{uuid_disp}@{n['server']}:{n['port']}"
        f"?encryption=none&security=reality&sni={n['sni']}&fp=chrome&pbk={n['pbk']}&sid={n['sid']}&type={n.get('network', 'tcp')}&uot=1"
    )
    if n.get("flow"):
        link += f"&flow={n['flow']}"
    link += f"#{urllib.parse.quote(n['title'])}"
    return link


def list_portal_nodes(show_secrets: bool = False) -> None:
    reg = load_registry()
    nodes = reg.get("nodes", [])
    vms = reg.get("vms", {})
    _, portal_host = _get_portal_domain_pair()

    print("=" * 65)
    print(f" 🌐 私有边缘订阅门户节点池 (https://{portal_host}) | 共 {len(nodes)} 个活跃节点")
    print("=" * 65)
    for i, n in enumerate(nodes, 1):
        kind = n.get("type", "").upper()
        extra = f"跳跃: {n['ports']}" if n.get("ports") else (f"中转: {n['detour']}" if n.get("detour") else "直连")
        bw_info = f" | Brutal {n['up_mbps']}/{n['down_mbps']}M" if n.get("up_mbps") else ""
        print(f"[{i}] {n.get('title')} ({kind} | {extra}{bw_info})")
        print(f"    ID:     {n.get('id')} | VM: {n.get('vm_id', 'N/A')}")
        print(f"    入口:   {n.get('server')}:{n.get('port')} (SNI: {n.get('sni')})")
        print(f"    链接:   {format_node_link(n, mask_secrets=not show_secrets)}")
        print("-" * 65)
    if not show_secrets:
        print("🔒 节点密码/UUID 已默认脱敏，如需明文导入链接请追加 --show-secrets")

    if vms:
        print(f"\n📦 已纳管实例 ({len(vms)} 台):")
        for vid, v in vms.items():
            prov = v.get("provider", "narwhal")
            tcp_tag = f"海外中转落地TCP:{v.get('vless_port')}" if v.get("vless_port") else "纯UDP(免TCP)"
            print(f"  - [{prov}] {v.get('label', vid)} ({vid[:8]}): {v.get('host')} | {tcp_tag} | UDP:{v.get('hy2_ports')}")

    print("\n🔗 私有鉴权订阅端点 (携带白名单 ?token=<TOKEN>):")
    print(f"  • Sing-box 1.14+: https://{portal_host}/sing-box.json?token=<TOKEN>")
    print(f"  • Sing-box 全局 : https://{portal_host}/sing-box-global.json?token=<TOKEN>")
    print(f"  • Clash / Mihomo: https://{portal_host}/clash.yaml?token=<TOKEN>")
    print(f"  • Shadowrocket  : https://{portal_host}/shadowrocket.yaml?token=<TOKEN>")
    print(f"  • Base64 直连源 : https://{portal_host}/sub.txt?token=<TOKEN>")


def _read_remote_reality_privkey(ssh: paramiko.SSHClient) -> str:
    rc, raw, _ = _ssh_exec(ssh, "cat /etc/sing-box/config.json 2>/dev/null")
    if rc == 0 and raw:
        try:
            cfg = json.loads(raw)
            for ib in cfg.get("inbounds", []):
                if ib.get("type") == "vless":
                    return (((ib.get("tls") or {}).get("reality") or {}).get("private_key")) or ""
        except Exception:
            pass
    return ""


def _read_remote_warp_config(ssh: paramiko.SSHClient):
    warp_ep = None
    remote_warp_uuid = ""
    rc, raw_cfg, _ = _ssh_exec(ssh, "cat /etc/sing-box/config.json 2>/dev/null")
    if rc == 0 and raw_cfg:
        try:
            cfg = json.loads(raw_cfg)
            for ep in cfg.get("endpoints", []):
                if ep.get("tag") == "warp-ep" and ep.get("type") == "wireguard" and ep.get("private_key"):
                    warp_ep = ep
                    break
            for ib in cfg.get("inbounds", []):
                if ib.get("type") == "vless":
                    for u in ib.get("users", []):
                        if u.get("name") == "warp-user" and u.get("uuid"):
                            remote_warp_uuid = u["uuid"]
                            break
        except Exception:
            pass
    if warp_ep is None:
        rc_zt, raw_zt, _ = _ssh_exec(ssh, "cat /root/zero_trust_credentials.json 2>/dev/null")
        if rc_zt == 0 and raw_zt:
            try:
                zt = json.loads(raw_zt)
                if zt.get("private_key"):
                    addrs = [a for a in (zt.get("v4_addr"), zt.get("v6_addr")) if a]
                    peer = {
                        "address": zt.get("peer_endpoint", "162.159.193.3"),
                        "port": int(zt.get("peer_port", 2408)),
                        "public_key": zt.get("peer_pub", "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="),
                        "allowed_ips": ["0.0.0.0/0", "::/0"],
                    }
                    if zt.get("reserved"):
                        peer["reserved"] = zt["reserved"]
                    warp_ep = {
                        "type": "wireguard",
                        "tag": "warp-ep",
                        "name": "wg0",
                        "private_key": zt["private_key"],
                        "address": addrs or ["100.96.0.1/32"],
                        "peers": [peer],
                        "mtu": 1280,
                    }
            except Exception:
                pass
    return warp_ep, remote_warp_uuid


def _verify_remote_singbox_alive(
    host_ip: str,
    ssh_host_port: int,
    fallback_password: str = None,
    username: str = "root",
    ssh_key_path: str = None,
    init_sys: str = "openrc",
) -> None:
    time.sleep(5)
    last_err = None
    status_cmd = "rc-service sing-box status" if init_sys == "openrc" else "systemctl is-active sing-box"
    for _ in range(5):
        try:
            v_ssh = connect_ssh(host_ip, ssh_host_port, fallback_password=fallback_password, username=username, ssh_key_path=ssh_key_path)
            try:
                rc, out, err = _ssh_exec(
                    v_ssh,
                    f"{status_cmd} && "
                    "pid=$(pidof sing-box 2>/dev/null | awk '{print $1}'); "
                    '[ -n "$pid" ] || pid=$(pgrep -x sing-box 2>/dev/null | head -n 1); '
                    '[ -n "$pid" ] && echo "sing-box PID=$pid"',
                    timeout=15,
                )
            finally:
                v_ssh.close()
            if rc == 0:
                print(f"  -> 重启后独立存活校验通过: {out.replace(chr(10), ' | ')}")
                return
            last_err = RuntimeError(f"sing-box 状态异常: {out} {err}")
        except Exception as e:
            last_err = e
        time.sleep(3)
    raise RuntimeError(f"sing-box 重启后存活校验失败: {last_err}")


NEARBY_DIRECT_REGIONS = {"JP", "HK", "SG", "KR", "TW"}


def _provision_remote_node_core(
    reg: dict,
    vm_id: str,
    provider: str,
    node_label: str,
    region_code: str,
    host_ip: str,
    ssh_host_port: int,
    ssh_pass: str,
    ssh_user: str,
    ssh_key_path: str,
    hy2_ports: list[int],
    hy2_listen_ports: list[int],
    need_vless_exit: bool,
    vpn_host_port: int,
    vless_listen_port: int,
    sni: str,
    bw_mbps: int,
    hy2_rate_limit: int,
    client_down_limit: int,
    rotate_keys: bool,
    include_tcp_direct: bool,
    explicit_ram_mb: int = None,
) -> None:
    """Shared SSH provisioning, ECDSA cert pinning, GOMEMLIMIT tuning, and registry/portal sync pipeline."""
    existing_vm_meta = (reg.get("vms") or {}).get(vm_id, {})
    prev_main_port = existing_vm_meta.get("hy2_main_port")
    hy2_main_port = prev_main_port if prev_main_port in hy2_ports else hy2_ports[0]

    print(f"[3/6] 连接 SSH ({ssh_user}@{host_ip}:{ssh_host_port}) 并探测环境与加固访问...")
    ssh = connect_ssh(host_ip, ssh_host_port, fallback_password=ssh_pass, username=ssh_user, ssh_key_path=ssh_key_path)
    init_sys, arch, detected_ram_mb = _detect_remote_env(ssh)
    ram_mb = int(explicit_ram_mb or detected_ram_mb or 128)
    harden_ssh_access(ssh, init_sys=init_sys)

    min_udp_buf = _detect_small_udp_buffer(ssh)
    effective_rate_cap = hy2_rate_limit
    if 0 < min_udp_buf < 524288 and hy2_rate_limit > 60:
        effective_rate_cap = 60
        print(f"  -> 检测到小内核 UDP 缓冲区 ({min_udp_buf // 1024}KB)，自动收敛 Hy2 速率至 60 Mbps 防丢包")

    srv_mbps = min(effective_rate_cap, max(10, int(bw_mbps * 0.95)))
    client_up_mbps = min(30, max(10, int(srv_mbps * 0.65)))
    if client_down_limit is not None:
        client_down_mbps = min(srv_mbps, max(10, int(client_down_limit)))
    elif region_code and region_code.upper() not in NEARBY_DIRECT_REGIONS and srv_mbps > 60:
        client_down_mbps = 60
        print(f"  -> 跨洲直连地域 ({region_code}) 客户端 Brutal 下行保守收敛至 60 Mbps (服务端 {srv_mbps} Mbps)")
    else:
        client_down_mbps = srv_mbps

    print(f"[4/6] 部署瘦身版 sing-box ({arch})、流量上报器与 ECDSA P-256 钉扎证书...")
    _install_singbox_lite_and_reporter(
        ssh,
        vm_id=vm_id,
        node_label=node_label,
        ram_mb=ram_mb,
        use_15min=bool(_iter_relay_exits_for_vm(reg, vm_id)),
        init_sys=init_sys,
        arch=arch,
    )

    hy2_pwd = existing_vm_meta.get("hy2_pwd") if (not rotate_keys and existing_vm_meta.get("hy2_pwd")) else secrets.token_urlsafe(18)

    user_uuid, priv_key, pub_key, short_id = "", "", "", ""
    if need_vless_exit:
        remote_priv = "" if rotate_keys else _read_remote_reality_privkey(ssh)
        if not rotate_keys and remote_priv and existing_vm_meta.get("vless_uuid") and existing_vm_meta.get("vless_pbk") and existing_vm_meta.get("vless_sid"):
            priv_key = remote_priv
            pub_key = existing_vm_meta["vless_pbk"]
            user_uuid = existing_vm_meta["vless_uuid"]
            short_id = existing_vm_meta["vless_sid"]
            print("  -> 已平滑复用现有 VLESS REALITY 落地密钥对（零断链）")
        else:
            _, kp_out, err = _ssh_exec(ssh, "/usr/local/bin/sing-box generate reality-keypair")
            for line in kp_out.splitlines():
                if "PrivateKey:" in line:
                    priv_key = line.split("PrivateKey:")[1].strip()
                elif "PublicKey:" in line:
                    pub_key = line.split("PublicKey:")[1].strip()
            if not priv_key or not pub_key:
                raise RuntimeError(f"生成 REALITY 密钥失败: {kp_out} {err}")
            user_uuid = str(uuid.uuid4())
            short_id = secrets.token_hex(4)

    cert_path = "/etc/sing-box/hy2_server.crt"
    key_path = "/etc/sing-box/hy2_server.key"
    cert_sh = f"""
set -e
mkdir -p /etc/sing-box
chmod 700 /etc/sing-box
CERT_TEXT=$(openssl x509 -in {cert_path} -noout -text 2>/dev/null || true)
if [ ! -f {cert_path} ] || ! printf '%s' "$CERT_TEXT" | grep -q "id-ecPublicKey" || ! printf '%s' "$CERT_TEXT" | grep -q "DNS:{DEFAULT_HY2_SNI}"; then
    openssl ecparam -name prime256v1 -genkey -noout -out {key_path}.new
    if ! openssl req -x509 -new -key {key_path}.new -out {cert_path}.new \
        -subj "/CN={DEFAULT_HY2_SNI}" -addext "subjectAltName=DNS:{DEFAULT_HY2_SNI},DNS:*.{DEFAULT_HY2_SNI}" -days 3650 2>/dev/null; then
        openssl req -x509 -new -key {key_path}.new -out {cert_path}.new \
            -subj "/CN={DEFAULT_HY2_SNI}" -days 3650
    fi
    chmod 600 {key_path}.new {cert_path}.new
    mv {key_path}.new {key_path}
    mv {cert_path}.new {cert_path}
fi
"""
    rc_cert, _, err_cert = _ssh_exec(ssh, cert_sh)
    if rc_cert != 0:
        raise RuntimeError(f"签发/升级 ECDSA 证书失败: {err_cert}")

    _, fp_raw, _ = _ssh_exec(ssh, f"openssl x509 -in {cert_path} -noout -fingerprint -sha256")
    hy2_cert_sha256 = fp_raw.split("=", 1)[-1].replace(":", "").strip().lower() if "=" in fp_raw else ""
    _, spki_raw, _ = _ssh_exec(
        ssh,
        f"openssl x509 -in {cert_path} -pubkey -noout | "
        "openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64",
    )
    hy2_spki_sha256 = spki_raw.strip()
    if hy2_cert_sha256 and hy2_spki_sha256:
        print(f"  -> 已提取 Hy2 证书钉扎指纹 (SPKI={hy2_spki_sha256[:12]}... / SHA256={hy2_cert_sha256[:12]}...)")

    print("[5/6] 写入服务端配置 (含纯 IPv4 出站解析与 Zero Trust WARP 保护) 并校验重启...")
    warp_ep, remote_warp_uuid = _read_remote_warp_config(ssh)
    old_warp_uuid = existing_vm_meta.get("vless_warp_uuid") or remote_warp_uuid
    warp_user_uuid = ""
    if need_vless_exit and warp_ep:
        warp_user_uuid = str(uuid.uuid4()) if rotate_keys else (old_warp_uuid or str(uuid.uuid4()))
        print("  -> 检测到 Zero Trust WARP 隧道，自动保留 warp-ep 端点与 warp-user IPv6 分流规则")

    reg.setdefault("vms", {}).setdefault(vm_id, {})["hy2_pwd"] = hy2_pwd
    if need_vless_exit and user_uuid:
        reg["vms"][vm_id]["vless_uuid"] = user_uuid
    ensure_account_credentials(reg, rotate_all_vm=(vm_id if rotate_keys else None))
    hy2_users, vless_users, stat_users, relay_routes = _build_vm_users_lists(
        reg,
        vm_id=vm_id,
        fallback_hy2_pwd=hy2_pwd,
        fallback_vless_uuid=(user_uuid if need_vless_exit else ""),
        warp_user_uuid=(warp_user_uuid if (need_vless_exit and warp_ep) else ""),
    )
    config = _build_vm_singbox_config(
        hy2_users=hy2_users,
        vless_users=vless_users,
        stat_users=stat_users,
        srv_mbps=srv_mbps,
        hy2_sni=DEFAULT_HY2_SNI,
        cert_path=cert_path,
        key_path=key_path,
        need_vless=need_vless_exit,
        container_port=vless_listen_port,
        vless_sni=sni,
        vless_priv_key=priv_key,
        vless_short_id=short_id,
        warp_ep=warp_ep,
        warp_user_uuid=warp_user_uuid,
        relay_routes=relay_routes,
        hy2_listen_ports=hy2_listen_ports,
    )

    _apply_and_restart_remote_singbox(ssh, config, init_sys=init_sys)
    ssh.close()
    _verify_remote_singbox_alive(
        host_ip, ssh_host_port, fallback_password=ssh_pass, username=ssh_user, ssh_key_path=ssh_key_path, init_sys=init_sys
    )

    print("[6/6] 更新本地注册表并加密推送至 Cloudflare 订阅门户...")
    vm_record = {
        "provider": provider,
        "init_sys": init_sys,
        "arch": arch,
        "ram_mb": ram_mb,
        "label": node_label,
        "region": region_code,
        "host": host_ip,
        "ssh_port": int(ssh_host_port),
        "ssh_user": ssh_user,
        "hy2_main_port": hy2_main_port,
        "hy2_ports": hy2_ports,
        "hy2_listen_ports": hy2_listen_ports,
        "hy2_pwd": hy2_pwd,
        "hy2_sni": DEFAULT_HY2_SNI,
        "hy2_cert_sha256": hy2_cert_sha256,
        "hy2_spki_sha256": hy2_spki_sha256,
        "up_mbps": srv_mbps,
        "down_mbps": srv_mbps,
        "client_up_mbps": client_up_mbps,
        "client_down_mbps": client_down_mbps,
    }
    if ssh_key_path:
        vm_record["ssh_key"] = ssh_key_path
    if need_vless_exit:
        vm_record.update({
            "vless_port": int(vpn_host_port),
            "vless_listen_port": int(vless_listen_port),
            "vless_uuid": user_uuid,
            "vless_pbk": pub_key,
            "vless_sid": short_id,
            "vless_sni": sni,
        })
        if warp_user_uuid:
            vm_record["vless_warp_uuid"] = warp_user_uuid
    reg.setdefault("vms", {})[vm_id] = vm_record

    short_id_prefix = vm_id[:8]
    new_hy2_title = f"{node_label}-直连"
    old_hy2_titles = {
        n.get("title")
        for n in reg.get("nodes", [])
        if n.get("id") == f"{short_id_prefix}-hy2" and n.get("title")
    }

    hy2_node_obj = {
        "id": f"{short_id_prefix}-hy2",
        "vm_id": vm_id,
        "title": new_hy2_title,
        "type": "hysteria2",
        "server": host_ip,
        "port": hy2_main_port,
        "ports": ",".join(str(p) for p in hy2_ports),
        "singbox_ports": [f"{p}:{p}" for p in hy2_ports],
        "hop_interval": "30s",
        "up_mbps": client_up_mbps,
        "down_mbps": client_down_mbps,
        "password": hy2_pwd,
        "sni": DEFAULT_HY2_SNI,
        "cert_sha256": hy2_cert_sha256,
        "spki_sha256": hy2_spki_sha256,
        "insecure": not bool(hy2_spki_sha256),
    }

    updated_nodes = []
    inserted_hy2 = False
    for n in reg.get("nodes", []):
        nid = n.get("id")
        if nid == f"{short_id_prefix}-hy2":
            updated_nodes.append(hy2_node_obj)
            inserted_hy2 = True
            continue
        if nid == f"{short_id_prefix}-vless":
            continue
        if n.get("vm_id") == vm_id and n.get("detour"):
            if n.get("type") == "hysteria2":
                n = dict(n)
                n["server"] = host_ip
                n["port"] = hy2_main_port
                n["password"] = hy2_pwd
                n["sni"] = DEFAULT_HY2_SNI
                n["cert_sha256"] = hy2_cert_sha256
                n["spki_sha256"] = hy2_spki_sha256
                n["insecure"] = not bool(hy2_spki_sha256)
            elif need_vless_exit:
                n = dict(n)
                is_warp_node = (
                    "warp" in str(n.get("id", "")).lower()
                    or "warp" in str(n.get("title", "")).lower()
                    or (old_warp_uuid and n.get("uuid") == old_warp_uuid)
                )
                n["server"] = host_ip
                n["port"] = int(vpn_host_port)
                n["uuid"] = warp_user_uuid if (is_warp_node and warp_user_uuid) else user_uuid
                n["pbk"] = pub_key
                n["sid"] = short_id
                n["sni"] = sni
        if n.get("detour") in old_hy2_titles:
            n = dict(n)
            n["detour"] = new_hy2_title
        updated_nodes.append(n)

    if not inserted_hy2:
        updated_nodes.append(hy2_node_obj)

    if include_tcp_direct and need_vless_exit:
        updated_nodes.append({
            "id": f"{short_id_prefix}-vless",
            "vm_id": vm_id,
            "title": f"{node_label} (VLESS Reality)",
            "type": "vless",
            "server": host_ip,
            "port": int(vpn_host_port),
            "uuid": user_uuid,
            "network": "tcp",
            "tls": True,
            "reality": True,
            "pbk": pub_key,
            "sid": short_id,
            "sni": sni,
        })

    reg["nodes"] = updated_nodes
    _refresh_relay_portal_nodes(reg, entry_vm_id=vm_id)
    save_registry(reg)
    sync_to_portal(reg)
    print("🎉 节点部署、链式拓扑自愈校验与 Cloudflare 门户同步完成！")


def deploy_triad_node(
    vm_id: str,
    api_key: str = None,
    password: str = None,
    sni: str = None,
    label: str = None,
    container_port: int = DEFAULT_CONTAINER_PORT,
    hy2_rate_limit: int = 100,
    client_down_limit: int = None,
    include_tcp_direct: bool = False,
    enable_vless_exit: bool = False,
    rotate_keys: bool = False,
):
    """Mode 1: Deploy node via Narwhal Cloud API (auto port-forward provisioning)."""
    api_key = api_key or get_secret("NARWHAL_API_KEY")
    if not api_key:
        raise RuntimeError("缺少 NARWHAL_API_KEY，请在 .env 中配置；若使用其他 NAT 商家请改用 `python natnet.py deploy-ssh`")
    sni = sni or DEFAULT_SNI
    reg = load_registry()
    existing_vm_meta = (reg.get("vms") or {}).get(vm_id, {})
    referenced_by_chain = any(
        n.get("vm_id") == vm_id and n.get("detour") and n.get("type", "vless") == "vless"
        for n in reg.get("nodes", [])
    )
    need_vless_exit = bool(enable_vless_exit or include_tcp_direct or referenced_by_chain)

    print("=" * 65)
    mode_desc = "Hysteria 2 + 海外链式落地 VLESS" if need_vless_exit else "纯 Hysteria 2 (10端口跳跃 · 免TCP)"
    print(f" 🚀 独角鲸云 API 自动化部署 [{mode_desc}]: {vm_id}")
    print("=" * 65)

    print("[1/6] 获取 VM 规格与网络配置...")
    vm = fetch_vm_info(vm_id, api_key)
    host_ip = vm.get("machine_entry_host")
    if not host_ip:
        raise RuntimeError("无法获取宿主机公网入口 IP (machine_entry_host 为空)")
    node_label = label or existing_vm_meta.get("label") or vm.get("machine_name", "节点")
    ssh_pass = password or vm.get("credentials", {}).get("password")
    ram_mb = int(vm.get("ram_mb") or 128)
    bw_mbps = int(vm.get("bandwidth_mbps") or hy2_rate_limit)
    region_code = str(vm.get("machine_region") or "").upper()

    print("[2/6] 检查并自动申请端口映射规则...")
    pfs = fetch_port_forwards(vm_id, api_key)
    ssh_host_port = None
    vpn_host_port = None
    for pf in pfs:
        gport = pf.get("guest_port")
        proto = pf.get("protocol", "").lower()
        if gport == 22 and proto == "tcp":
            ssh_host_port = pf.get("host_port")
        elif gport == container_port and proto == "tcp" and vpn_host_port is None:
            vpn_host_port = pf.get("host_port")

    if not ssh_host_port:
        raise RuntimeError("未找到映射到容器 22 端口的 SSH 端口转发规则！")

    if need_vless_exit and not vpn_host_port:
        for _ in range(10):
            cand = random.randint(45000, 59000)
            res = add_port_forward(vm_id, "tcp", cand, container_port, "vless-exit", api_key)
            if res.get("code") == 0:
                vpn_host_port = cand
                print(f"  -> 自动申请海外链式落地 TCP 端口: {cand} -> {container_port}")
                break
        if not vpn_host_port:
            raise RuntimeError("自动申请链式落地 TCP 端口映射失败")

    hy2_ports = _ensure_hy2_udp_ports(vm_id, pfs, api_key)
    if not hy2_ports:
        raise RuntimeError("未能分配 Hysteria 2 UDP 端口映射")

    _provision_remote_node_core(
        reg=reg,
        vm_id=vm_id,
        provider="narwhal",
        node_label=node_label,
        region_code=region_code,
        host_ip=host_ip,
        ssh_host_port=ssh_host_port,
        ssh_pass=ssh_pass,
        ssh_user="root",
        ssh_key_path=None,
        hy2_ports=hy2_ports,
        hy2_listen_ports=[DEFAULT_HY2_PORT],
        need_vless_exit=need_vless_exit,
        vpn_host_port=vpn_host_port or 0,
        vless_listen_port=container_port,
        sni=sni,
        bw_mbps=bw_mbps,
        hy2_rate_limit=hy2_rate_limit,
        client_down_limit=client_down_limit,
        rotate_keys=rotate_keys,
        include_tcp_direct=include_tcp_direct,
        explicit_ram_mb=ram_mb,
    )


def deploy_ssh_node(
    host: str,
    udp_ports_spec: str,
    label: str,
    node_id: str = None,
    ssh_port: int = 22,
    ssh_user: str = "root",
    password: str = None,
    ssh_key: str = None,
    guest_hy2_port: int = None,
    enable_vless_exit: bool = False,
    vless_port: int = None,
    container_port: int = None,
    sni: str = None,
    region: str = "",
    bw_mbps: int = 100,
    hy2_rate_limit: int = 100,
    client_down_limit: int = None,
    rotate_keys: bool = False,
    include_tcp_direct: bool = False,
):
    """Mode 2: Deploy node on ANY generic SSH NAT container or standalone VPS without provider API."""
    host_clean = host.strip()
    vm_id = (node_id or hashlib.sha256(f"{host_clean}:{ssh_port}".encode("utf-8")).hexdigest()[:12]).strip()
    hy2_ports = parse_port_spec(udp_ports_spec, max_ports=12)
    if not hy2_ports:
        raise RuntimeError("请通过 --udp-ports 提供至少 1 个可用外网 UDP 端口 (如 '40101-40110' 或 '40101,40105')")

    reg = load_registry()
    referenced_by_chain = any(
        n.get("vm_id") == vm_id and n.get("detour") and n.get("type", "vless") == "vless"
        for n in reg.get("nodes", [])
    )
    need_vless_exit = bool(enable_vless_exit or include_tcp_direct or referenced_by_chain or vless_port)
    if need_vless_exit and not vless_port:
        existing_vport = ((reg.get("vms") or {}).get(vm_id) or {}).get("vless_port")
        if existing_vport:
            vless_port = int(existing_vport)
        else:
            raise RuntimeError("启用 --enable-vless-exit 时，通用 SSH 模式必须通过 --vless-port 指定一个可用外网 TCP 端口")

    # If guest_hy2_port is explicitly given (e.g. 8443), host DNATs all UDP ports -> single guest port;
    # otherwise default to 1:1 port mapping (sing-box listens directly on each port in hy2_ports, zero iptables needed!)
    hy2_listen_ports = [int(guest_hy2_port)] if guest_hy2_port else list(hy2_ports)
    vless_listen_port = int(container_port) if container_port else (int(vless_port) if vless_port else DEFAULT_CONTAINER_PORT)

    print("=" * 65)
    mode_desc = "Hysteria 2 + 海外链式落地 VLESS" if need_vless_exit else "纯 Hysteria 2 (多端口跳跃 · 免TCP)"
    port_map_desc = f"DNAT -> :{guest_hy2_port}" if guest_hy2_port else f"1:1 同端口直监 ({len(hy2_ports)} 个端口)"
    print(f" 🚀 通用 SSH 节点自动化部署 [{mode_desc} | {port_map_desc}]: {label} ({vm_id[:8]})")
    print("=" * 65)
    print(f"[1/6] 目标主机: {ssh_user}@{host_clean}:{ssh_port} | 外网跳跃 UDP 池: {hy2_ports}")
    print("[2/6] 校验端口映射参数就绪...")

    _provision_remote_node_core(
        reg=reg,
        vm_id=vm_id,
        provider="ssh",
        node_label=label,
        region_code=(region or "").upper(),
        host_ip=host_clean,
        ssh_host_port=int(ssh_port),
        ssh_pass=password,
        ssh_user=ssh_user,
        ssh_key_path=ssh_key,
        hy2_ports=hy2_ports,
        hy2_listen_ports=hy2_listen_ports,
        need_vless_exit=need_vless_exit,
        vpn_host_port=int(vless_port or 0),
        vless_listen_port=vless_listen_port,
        sni=sni or DEFAULT_SNI,
        bw_mbps=int(bw_mbps),
        hy2_rate_limit=int(hy2_rate_limit),
        client_down_limit=client_down_limit,
        rotate_keys=rotate_keys,
        include_tcp_direct=include_tcp_direct,
        explicit_ram_mb=None,
    )


def _find_vm_or_node(reg: dict, query: str, prefer_hy2: bool = False):
    q = query.lower()
    nodes = reg.get("nodes", [])
    vms = reg.get("vms", {})

    if prefer_hy2:
        for n in nodes:
            if n.get("type") == "hysteria2" and (q in n.get("id", "").lower() or q in n.get("vm_id", "").lower() or q in n.get("title", "").lower()):
                return "node", n

    for vid, v in vms.items():
        if q in vid.lower() or q in v.get("label", "").lower():
            return "vm", {"vm_id": vid, **v}

    for n in nodes:
        if q in n.get("id", "").lower() or q in n.get("vm_id", "").lower() or q in n.get("title", "").lower():
            return "node", n
    return None, None


def register_chain_node(entry_query: str, exit_query: str, title: str = None, proto: str = "vless") -> bool:
    reg = load_registry()
    e_kind, entry_obj = _find_vm_or_node(reg, entry_query, prefer_hy2=True)
    x_kind, exit_obj = _find_vm_or_node(reg, exit_query, prefer_hy2=(proto == "hy2"))

    if not entry_obj:
        print(f"[Error] 未找到匹配的前置入口节点: '{entry_query}'")
        return False
    if not exit_obj:
        print(f"[Error] 未找到匹配的落地出口节点: '{exit_query}'")
        return False

    if e_kind == "node":
        entry_title = entry_obj["title"]
        entry_vm_id = entry_obj.get("vm_id", entry_obj["id"])
        entry_up = int(entry_obj.get("up_mbps") or 0)
        entry_down = int(entry_obj.get("down_mbps") or 0)
    else:
        entry_vm_id = entry_obj["vm_id"]
        matching = [n for n in reg.get("nodes", []) if n.get("vm_id") == entry_vm_id and n.get("type") == "hysteria2" and not n.get("detour")]
        entry_title = matching[0]["title"] if matching else f"{entry_obj['label']}-直连"
        entry_up = int(matching[0].get("up_mbps") or entry_obj.get("client_up_mbps") or 0) if matching else int(entry_obj.get("client_up_mbps") or 0)
        entry_down = int(matching[0].get("down_mbps") or entry_obj.get("client_down_mbps") or 0) if matching else int(entry_obj.get("client_down_mbps") or 0)

    if proto == "hy2":
        if x_kind == "vm":
            exit_vm_id = exit_obj["vm_id"]
            exit_host = exit_obj["host"]
            exit_port = exit_obj.get("hy2_main_port")
            exit_pwd = exit_obj.get("hy2_pwd")
            exit_sni = exit_obj.get("hy2_sni", DEFAULT_HY2_SNI)
            exit_cert = exit_obj.get("hy2_cert_sha256", "")
            exit_spki = exit_obj.get("hy2_spki_sha256", "")
            exit_up = int(exit_obj.get("client_up_mbps") or 0)
            exit_down = int(exit_obj.get("client_down_mbps") or 0)
            exit_label = exit_obj.get("label", exit_vm_id[:8])
        else:
            exit_vm_id = exit_obj.get("vm_id", exit_obj["id"])
            exit_host = exit_obj["server"]
            exit_port = exit_obj.get("port")
            exit_pwd = exit_obj.get("password")
            exit_sni = exit_obj.get("sni", DEFAULT_HY2_SNI)
            exit_cert = exit_obj.get("cert_sha256", "")
            exit_spki = exit_obj.get("spki_sha256", "")
            exit_up = int(exit_obj.get("up_mbps") or 0)
            exit_down = int(exit_obj.get("down_mbps") or 0)
            exit_label = exit_obj.get("title", exit_vm_id[:8])

        if not exit_pwd or not exit_port:
            print(f"[Error] 落地节点 '{exit_label}' 缺少 Hysteria 2 参数！")
            return False

        if not title:
            title = f"{exit_label}-UDP中转"

        # 第二跳 Hy2 速率不得高于前置入口外层速率，避免双层 Brutal 爆缓冲
        cap_up = min(x for x in (entry_up, exit_up) if x > 0) if (entry_up > 0 or exit_up > 0) else 0
        cap_down = min(x for x in (entry_down, exit_down) if x > 0) if (entry_down > 0 or exit_down > 0) else 0

        chain_id = f"chain-hy2-{exit_vm_id[:8]}-via-{entry_vm_id[:8]}"
        chain_entry = {
            "id": chain_id,
            "vm_id": exit_vm_id,
            "title": title,
            "type": "hysteria2",
            "server": exit_host,
            "port": exit_port,
            "password": exit_pwd,
            "sni": exit_sni,
            "cert_sha256": exit_cert,
            "spki_sha256": exit_spki,
            "insecure": not bool(exit_spki),
            "detour": entry_title,
        }
        if cap_up > 0 and cap_down > 0:
            chain_entry["up_mbps"] = cap_up
            chain_entry["down_mbps"] = cap_down
    else:
        if x_kind == "vm":
            exit_vm_id = exit_obj["vm_id"]
            exit_host = exit_obj["host"]
            exit_port = exit_obj.get("vless_port")
            exit_uuid = exit_obj.get("vless_uuid")
            exit_pbk = exit_obj.get("vless_pbk")
            exit_sid = exit_obj.get("vless_sid")
            exit_sni = exit_obj.get("vless_sni", DEFAULT_SNI)
            exit_label = exit_obj.get("label", exit_vm_id[:8])
        else:
            exit_vm_id = exit_obj.get("vm_id", exit_obj["id"])
            exit_host = exit_obj["server"]
            exit_port = exit_obj.get("port")
            exit_uuid = exit_obj.get("uuid")
            exit_pbk = exit_obj.get("pbk")
            exit_sid = exit_obj.get("sid")
            exit_sni = exit_obj.get("sni", DEFAULT_SNI)
            exit_label = exit_obj.get("title", exit_vm_id[:8])

        if not exit_uuid or not exit_pbk or not exit_port:
            print(f"[Error] 落地节点 '{exit_label}' 尚未启用海外中转落地 VLESS 引擎！请先执行: python natnet.py deploy-vpn {exit_vm_id} --enable-vless-exit (或 deploy-ssh --enable-vless-exit)")
            return False

        if not title:
            title = f"{exit_label}-中转"

        chain_id = f"chain-{exit_vm_id[:8]}-via-{entry_vm_id[:8]}"
        chain_entry = {
            "id": chain_id,
            "vm_id": exit_vm_id,
            "title": title,
            "type": "vless",
            "server": exit_host,
            "port": exit_port,
            "uuid": exit_uuid,
            "network": "tcp",
            "tls": True,
            "reality": True,
            "pbk": exit_pbk,
            "sid": exit_sid,
            "sni": exit_sni,
            "detour": entry_title,
        }

    nodes = [n for n in reg.get("nodes", []) if n.get("id") != chain_id]
    nodes.append(chain_entry)
    reg["nodes"] = nodes
    save_registry(reg)
    print(f"-> 已添加链式节点至注册表: {title} (detour -> {entry_title})")
    return sync_to_portal(reg)


def delete_portal_node(node_query: str, cascade: bool = False) -> bool:
    reg = load_registry()
    q = node_query.lower()
    nodes = reg.get("nodes", [])
    matched = [n for n in nodes if q in n.get("id", "").lower() or q in n.get("title", "").lower()]
    if not matched:
        print(f"[Error] 未找到匹配节点: '{node_query}'")
        return False

    matched_ids = {n.get("id") for n in matched}
    removed_titles = {n.get("title") for n in matched if n.get("title")}
    dependent_chains = [
        n for n in nodes
        if n.get("id") not in matched_ids and n.get("detour") in removed_titles
    ]
    if dependent_chains and not cascade:
        dep_names = ", ".join(str(n.get("title") or n.get("id")) for n in dependent_chains)
        print(
            f"[Error] 拒绝删除：以下链式中转节点依赖待删除节点 ({', '.join(sorted(removed_titles))}) 作为前置 detour: {dep_names}"
        )
        print("        为避免推送损坏配置导致客户端报错，请先删除依赖链式节点，或追加 --cascade 联动移除。")
        return False

    drop_ids = matched_ids | ({n.get("id") for n in dependent_chains} if cascade else set())
    kept = [n for n in nodes if n.get("id") not in drop_ids]
    removed = [str(n.get("title") or n.get("id")) for n in nodes if n.get("id") in drop_ids]
    reg["nodes"] = kept
    save_registry(reg)
    print(f"-> 已移除节点: {', '.join(removed)}")
    return sync_to_portal(reg)


def _cf_kv_request(path: str, method: str = "GET", timeout: int = 15):
    sys.path.insert(0, SCRIPT_DIR)
    import update_worker_portal as uwp
    pcfg = uwp.get_portal_config(auto_provision=True)
    url = f"https://api.cloudflare.com/client/v4/accounts/{pcfg['account_id']}/storage/kv/namespaces/{pcfg['kv_id']}/{path.lstrip('/')}"
    headers = uwp.get_cf_auth_headers()
    status, _, _, raw = _http_request(
        url,
        method=method,
        headers=headers,
        timeout=timeout,
        err_prefix="Cloudflare KV 请求失败",
    )
    return status, raw.decode("utf-8", errors="replace")


def _subnet_prefix(ip: str) -> str:
    parts = str(ip or "").split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return ".".join(parts[:3]) + ".0/24"
    if ":" in str(ip or ""):
        return ":".join(str(ip).split(":")[:4]) + "::/64"
    return str(ip or "")


def _format_traffic_bytes(num_bytes: float) -> str:
    n = float(num_bytes or 0)
    if n <= 0:
        return "0 B"
    units = ["B", "KB", "MB", "GB", "TB", "PB"]
    idx = 0
    while n >= 1024.0 and idx < len(units) - 1:
        n /= 1024.0
        idx += 1
    return f"{int(round(n))} B" if idx == 0 else f"{n:.2f} {units[idx]}"


def _current_cst_month() -> str:
    from datetime import datetime, timedelta, timezone
    return datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m")


def _list_portal_kv_keys(prefix: str):
    """分页列举 PORTAL_KV 中指定前缀的所有键，返回 (keys_list, error_msg)。"""
    kv_keys = []
    cursor = None
    while True:
        q_path = f"keys?prefix={urllib.parse.quote(prefix, safe='')}" + (
            f"&cursor={urllib.parse.quote(cursor, safe='')}" if cursor else ""
        )
        keys_code, keys_raw = _cf_kv_request(q_path)
        if keys_code != 200:
            return None, f"HTTP {keys_code}"
        try:
            payload = json.loads(keys_raw)
            for item in (payload.get("result") or []):
                name = item.get("name", "")
                if name.startswith(prefix):
                    kv_keys.append(name)
            cursor = (payload.get("result_info") or {}).get("cursor") or None
            if not cursor:
                break
        except Exception as exc:
            return None, str(exc)
    return kv_keys, None


def _list_portal_kv_token_keys():
    """分页列举 PORTAL_KV 中所有 token:* 键，返回 (keys_list, error_msg)。"""
    return _list_portal_kv_keys("token:")


def _cf_kv_put_json(kv_key: str, data: dict, timeout: int = 15):
    sys.path.insert(0, SCRIPT_DIR)
    import update_worker_portal as uwp
    pcfg = uwp.get_portal_config(auto_provision=True)
    url = (
        f"https://api.cloudflare.com/client/v4/accounts/{pcfg['account_id']}"
        f"/storage/kv/namespaces/{pcfg['kv_id']}/values/{urllib.parse.quote(kv_key, safe='')}"
    )
    headers = uwp.get_cf_auth_headers()
    headers["Content-Type"] = "application/json"
    body = json.dumps(data, ensure_ascii=False).encode("utf-8")
    status, _, _, raw = _http_request(
        url,
        method="PUT",
        headers=headers,
        data=body,
        timeout=timeout,
        err_prefix="Cloudflare KV 写入失败",
    )
    return status, raw.decode("utf-8", errors="replace")


RELAY_REGION_META = {
    "hongkong": ("🇭🇰 香港-落地", "hk", 1),
    "singapore": ("🇸🇬 新加坡-落地", "sg", 2),
    "tokyo": ("🇯🇵 东京-落地", "jp", 3),
    "taiwan": ("🇹🇼 台湾-落地", "tw", 4),
    "bangkok": ("🇹🇭 曼谷-落地", "th", 5),
    "virginia": ("🇺🇸 美东-落地", "us", 6),
    "paloalto": ("🇺🇸 硅谷-落地", "us", 7),
    "losangeles": ("🇺🇸 洛杉矶-落地", "us", 8),
    "newyork": ("🇺🇸 纽约-落地", "us", 9),
    "toronto": ("🇨🇦 加拿大-落地", "ca", 10),
    "london": ("🇬🇧 英国-落地", "uk", 11),
    "frankfurt": ("🇩🇪 德国-落地", "de", 12),
    "paris": ("🇫🇷 法国-落地", "fr", 13),
    "brussels": ("🇧🇪 比利时-落地", "be", 14),
    "vienna": ("🇦🇹 奥地利-落地", "at", 15),
    "milan": ("🇮🇹 意大利-落地", "it", 16),
    "stockholm": ("🇸🇪 瑞典-落地", "se", 17),
    "bucharest": ("🇷🇴 罗马尼亚-落地", "ro", 18),
}


def _normalize_relay_region(raw_name: str) -> tuple[str, str, str, int]:
    """Map an upstream proxy name like 'Hong Kong-VLESS' or '🇸🇬 Singapore 3²' into (key, title, region, sort_order)."""
    base = re.sub(r"-(?:VLESS|Hy2|Hysteria2|Trojan|VMess)$", "", str(raw_name or "").strip(), flags=re.I)
    # Strip leading emoji/non-ASCII prefixes and trailing node index / superscript digits (e.g. '🇸🇬 Singapore 3²').
    ascii_base = re.sub(r"[^\x20-\x7e]+", " ", base).strip()
    ascii_base = re.sub(r"[\s0-9]+$", "", ascii_base).strip()
    key = re.sub(r"[^a-z0-9]+", "", ascii_base.lower())[:16] or "exit"
    if key in RELAY_REGION_META:
        title, region, order = RELAY_REGION_META[key]
        return key, title, region, order
    short_base = ascii_base[:6] if ascii_base else key[:6]
    return key, f"🌐 {short_base}-落地", key[:2], 99


def _select_exit_protocol(exit_cfg: dict, prefer_proto: str, cap_up: int = 0, cap_down: int = 0) -> dict:
    """Select active protocol ('hysteria2' or 'vless') on a relay exit while preserving alt params."""
    out = dict(exit_cfg)
    want_hy2 = str(prefer_proto or "hy2").lower() in ("hy2", "hysteria2")
    has_hy2 = bool(out.get("password") or out.get("hy2_password") or out.get("uuid"))
    has_vless = bool(out.get("uuid") and out.get("pbk"))
    if want_hy2 and has_hy2:
        out["type"] = "hysteria2"
        out["password"] = str(out.get("password") or out.get("hy2_password") or out.get("uuid"))
        out.setdefault("insecure", True)
        if cap_up > 0 and cap_down > 0:
            out["up_mbps"] = int(cap_up)
            out["down_mbps"] = int(cap_down)
    elif has_vless:
        out["type"] = "vless"
        out.pop("up_mbps", None)
        out.pop("down_mbps", None)
    elif has_hy2:
        out["type"] = "hysteria2"
        out["password"] = str(out.get("password") or out.get("hy2_password") or out.get("uuid"))
        out.setdefault("insecure", True)
        if cap_up > 0 and cap_down > 0:
            out["up_mbps"] = int(cap_up)
            out["down_mbps"] = int(cap_down)
    return out


def _parse_upstream_clash_exits(
    raw_yaml: str,
    prefer_proto: str = "hy2",
    cap_up: int = 0,
    cap_down: int = 0,
) -> list[dict]:
    """Parse upstream Clash YAML proxies into deduplicated server-side outbound definitions."""
    import yaml

    data = yaml.safe_load(raw_yaml)
    proxies = data.get("proxies", []) if isinstance(data, dict) else []
    by_region = {}
    for p in proxies:
        if not isinstance(p, dict):
            continue
        pname = str(p.get("name") or "").strip()
        ptype = str(p.get("type") or "").lower()
        server = str(p.get("server") or "").strip()
        port = p.get("port")
        if not pname or not server or not port or ptype not in ("vless", "hysteria2"):
            continue
        key, title, region, order = _normalize_relay_region(pname)
        item = by_region.setdefault(
            key,
            {
                "key": key,
                "region": region,
                "title": title,
                "outbound_tag": f"exit-{key}",
                "server": server,
                "port": int(port),
                "_order": order,
            },
        )
        if ptype == "vless":
            ropts = p.get("reality-opts") or {}
            pbk = str(ropts.get("public-key") or "").strip()
            uuid_val = str(p.get("uuid") or "").strip()
            if not uuid_val or not pbk:
                continue
            item.update({
                "server": server,
                "port": int(port),
                "uuid": uuid_val,
                "network": str(p.get("network") or "tcp"),
                "sni": str(p.get("servername") or item.get("sni") or "www.microsoft.com"),
                "fp": str(p.get("fingerprint") or p.get("client-fingerprint") or "chrome"),
                "pbk": pbk,
                "sid": str(ropts.get("short-id") or ""),
            })
            if p.get("flow"):
                item["flow"] = str(p["flow"])
        else:
            pwd_val = str(p.get("password") or "").strip()
            if not pwd_val:
                continue
            item.update({
                "hy2_password": pwd_val,
                "password": pwd_val,
                "sni": str(p.get("sni") or item.get("sni") or "www.microsoft.com"),
                "insecure": bool(p.get("skip-cert-verify", True)),
            })

    ordered = []
    for item in sorted(by_region.values(), key=lambda x: (x.pop("_order", 99), x["key"])):
        selected = _select_exit_protocol(item, prefer_proto=prefer_proto, cap_up=cap_up, cap_down=cap_down)
        if selected.get("type") in ("vless", "hysteria2"):
            ordered.append(selected)
    return ordered


def _refresh_relay_portal_nodes(reg: dict, entry_vm_id: str = None) -> None:
    """Sync reg['nodes'] relay-landing-* entries to mirror entry VM Hy2 params & pool exits."""
    vms = reg.get("vms") or {}
    accounts = reg.get("accounts") or {}
    admin_acc = next((acc for acc in accounts.values() if acc.get("uid") == "u_admin"), None)
    pools = reg.get("relay_pools") or {}

    def _should_drop_relay_node(n: dict) -> bool:
        nid = str(n.get("id") or "")
        npool = str(n.get("pool") or "")
        if not (npool or nid.startswith("relay-")):
            return False
        if not entry_vm_id:
            return True
        if npool in pools:
            return str((pools[npool] or {}).get("entry_vm_id") or "") == str(entry_vm_id)
        return str(n.get("vm_id") or "") == str(entry_vm_id)

    kept_nodes = [
        n for n in (reg.get("nodes") or [])
        if not _should_drop_relay_node(n)
    ]

    for pid, pool_cfg in pools.items():
        vid = str(pool_cfg.get("entry_vm_id") or "")
        if entry_vm_id and vid != str(entry_vm_id):
            continue
        vinfo = vms.get(vid)
        if not vinfo:
            continue
        entry_hy2_node = next(
            (n for n in kept_nodes if n.get("vm_id") == vid and n.get("type") == "hysteria2" and not n.get("detour") and not n.get("pool")),
            None,
        )
        entry_title = (entry_hy2_node or {}).get("title") or f"{vinfo.get('label', vid[:8])}-直连"
        hy2_ports = vinfo.get("hy2_ports") or []
        ports_str = (entry_hy2_node or {}).get("ports") or ",".join(str(p) for p in hy2_ports)
        sb_ports = (entry_hy2_node or {}).get("singbox_ports") or [f"{p}:{p}" for p in hy2_ports]
        group_name = pool_cfg.get("group") or "🌐 落地IP"

        for ex in (pool_cfg.get("exits") or []):
            ek = ex.get("key")
            if not ek:
                continue
            cred_key = f"{vid}:{ek}"
            admin_pwd = ((admin_acc or {}).get("hy2_pwds") or {}).get(cred_key) or vinfo.get("hy2_pwd") or ""
            kept_nodes.append({
                "id": f"relay-{pid}-{ek}",
                "vm_id": vid,
                "pool": pid,
                "group": group_name,
                "exit_key": ek,
                "cred_key": cred_key,
                "relay_entry_title": entry_title,
                "title": ex.get("title") or ek,
                "type": "hysteria2",
                "server": vinfo["host"],
                "port": int(vinfo["hy2_main_port"]),
                "ports": ports_str,
                "singbox_ports": sb_ports,
                "hop_interval": "30s",
                "up_mbps": int(vinfo.get("client_up_mbps") or 24),
                "down_mbps": int(vinfo.get("client_down_mbps") or 38),
                "password": admin_pwd,
                "sni": vinfo.get("hy2_sni") or DEFAULT_HY2_SNI,
                "cert_sha256": vinfo.get("hy2_cert_sha256") or "",
                "spki_sha256": vinfo.get("hy2_spki_sha256") or "",
                "insecure": not bool(vinfo.get("hy2_spki_sha256")),
            })

    reg["nodes"] = kept_nodes


def sync_relay_pool(
    pool_id: str = "landing",
    sub_url: str = None,
    entry_query: str = None,
    quota_gb: float = None,
    reset_day: int = None,
    prefer_proto: str = None,
    from_cache: bool = False,
    deploy: bool = True,
) -> bool:
    """拉取上游落地订阅（或切换缓存出口协议）并更新 relay_pools、一人一密派生凭据、入口服务端与门户。"""
    reg = load_registry()
    pools = reg.setdefault("relay_pools", {})
    pool = pools.get(pool_id) or {}

    eff_url = (sub_url or pool.get("sub_url") or "").strip()
    if not eff_url and not from_cache:
        raise RuntimeError(f"relay_pools['{pool_id}'] 缺少上游订阅链接，请传入 --sub-url")

    entry_vm_id = pool.get("entry_vm_id")
    if entry_query:
        kind, obj = _find_vm_or_node(reg, entry_query, prefer_hy2=True)
        if not obj:
            raise RuntimeError(f"未找到匹配的入口 VM/节点: {entry_query}")
        entry_vm_id = obj["vm_id"] if kind == "vm" else obj.get("vm_id")
    if not entry_vm_id or entry_vm_id not in (reg.get("vms") or {}):
        vms = reg.get("vms") or {}
        jp_vid = next(
            (vid for vid, v in vms.items() if "日本" in str(v.get("label", "")) or str(v.get("region", "")).upper() == "JP"),
            None,
        )
        entry_vm_id = jp_vid or next(iter(vms), "")
    if not entry_vm_id:
        raise RuntimeError("注册表中没有可用作中转入口的 VM")

    entry_vm = (reg.get("vms") or {}).get(entry_vm_id) or {}
    cap_up = int(entry_vm.get("client_up_mbps") or 24)
    cap_down = int(entry_vm.get("client_down_mbps") or 38)
    eff_proto = (prefer_proto or pool.get("prefer_proto") or "hy2").lower()

    exits = None
    if not from_cache:
        print(f"[*] 正在拉取上游落地订阅 ({pool_id}, 目标协议: {eff_proto.upper()})...")
        try:
            st, _, _, raw = _http_request(
                eff_url,
                headers={"User-Agent": "clash-verge/v2.0.0"},
                timeout=25,
                err_prefix="拉取上游落地订阅失败",
            )
            if st >= 400:
                raise RuntimeError(f"上游订阅返回 HTTP {st}")
            exits = _parse_upstream_clash_exits(
                raw.decode("utf-8", errors="replace"),
                prefer_proto=eff_proto,
                cap_up=cap_up,
                cap_down=cap_down,
            )
        except Exception as exc:
            if pool.get("exits"):
                print(f"  -> [Warning] 上游拉取异常 ({exc})，自动回退使用本地已缓存的 {len(pool['exits'])} 个出口参数切换协议")
            else:
                raise
    if exits is None:
        cached_exits = pool.get("exits") or []
        if not cached_exits:
            raise RuntimeError("未从上游获取到可用节点，且本地无缓存出口")
        exits = [_select_exit_protocol(ex, prefer_proto=eff_proto, cap_up=cap_up, cap_down=cap_down) for ex in cached_exits]

    if not exits:
        raise RuntimeError("未解析出任何可用 VLESS/Hysteria2 节点")

    pools[pool_id] = {
        "label": pool.get("label") or "落地IP",
        "group": pool.get("group") or "🌐 落地IP",
        "entry_vm_id": entry_vm_id,
        "sub_url": eff_url,
        "prefer_proto": eff_proto,
        "quota_gb": float(quota_gb if quota_gb is not None else (pool.get("quota_gb") or 100)),
        "reset_day": int(reset_day if reset_day is not None else (pool.get("reset_day") or 1)),
        "enforce_quota": bool(pool.get("enforce_quota", False)),
        "over_quota_action": str(pool.get("over_quota_action") or "reject"),
        "offset_bytes": int(pool.get("offset_bytes") or 0),
        "exits": exits,
    }
    ensure_account_credentials(reg)
    _refresh_relay_portal_nodes(reg, entry_vm_id=entry_vm_id)
    save_registry(reg)
    proto_summary = ", ".join(f"{e['title']}({e['type']})" for e in exits)
    print(f"  -> 已就绪 {len(exits)} 个落地出口 [{proto_summary}] -> 入口 VM {entry_vm_id[:8]} (限速 {cap_up}/{cap_down}M)")

    if deploy:
        return sync_all_nodes_users()
    return sync_to_portal(reg)



def sync_all_nodes_users(api_key: str = None) -> bool:
    """Sync per-user credentials, sing-box-lite binary, and hourly reporter across ALL managed nodes (Narwhal & SSH)."""
    reg = load_registry()
    ensure_account_credentials(reg)
    _refresh_relay_portal_nodes(reg)
    save_registry(reg)
    vms = reg.get("vms") or {}
    if not vms:
        print("[Info] 注册表中暂无已纳管节点，仅加密同步 Cloudflare 订阅门户...")
        return sync_to_portal(reg)

    ordered_vm_ids = sorted(
        vms.keys(),
        key=lambda vid: (1 if str(vms[vid].get("region", "")).upper() in NEARBY_DIRECT_REGIONS else 0, vid),
    )
    print("=" * 68)
    print(f" 👥 一键同步一人一密凭据与流量上报至 {len(ordered_vm_ids)} 台实例")
    print("=" * 68)

    for vid in ordered_vm_ids:
        vinfo = vms[vid]
        label = vinfo.get("label") or vid[:8]
        host_ip = vinfo.get("host")
        ssh_port = int(vinfo.get("ssh_port") or 22)
        ssh_user = vinfo.get("ssh_user") or "root"
        ssh_key = vinfo.get("ssh_key")
        hy2_pwd = vinfo.get("hy2_pwd")
        vless_uuid = vinfo.get("vless_uuid") or ""
        srv_mbps = int(vinfo.get("up_mbps") or 100)
        hy2_listen_ports = vinfo.get("hy2_listen_ports") or [DEFAULT_HY2_PORT]
        vless_listen_port = int(vinfo.get("vless_listen_port") or DEFAULT_CONTAINER_PORT)
        need_vless = bool(vless_uuid)
        sni = vinfo.get("vless_sni") or DEFAULT_SNI
        short_id = vinfo.get("vless_sid") or ""
        has_relay = bool(_iter_relay_exits_for_vm(reg, vid))

        print(f"\n[*] 同步实例: {label} ({vid[:8]} | {ssh_user}@{host_ip}:{ssh_port})")
        ssh = connect_ssh(host_ip, ssh_port, username=ssh_user, ssh_key_path=ssh_key)
        init_sys = vinfo.get("init_sys") or "openrc"
        try:
            init_sys, arch, detected_ram = _detect_remote_env(ssh)
            ram_mb = int(vinfo.get("ram_mb") or detected_ram or 128)
            _install_singbox_lite_and_reporter(
                ssh, vm_id=vid, node_label=label, ram_mb=ram_mb, use_15min=has_relay, init_sys=init_sys, arch=arch
            )
            warp_ep, remote_warp_uuid = _read_remote_warp_config(ssh)
            warp_user_uuid = (vinfo.get("vless_warp_uuid") or remote_warp_uuid) if (need_vless and warp_ep) else ""
            priv_key = _read_remote_reality_privkey(ssh) if need_vless else ""
            if need_vless and not priv_key:
                raise RuntimeError(f"实例 {label} 缺少远端 REALITY 私钥，请重新执行 deploy-vpn / deploy-ssh --enable-vless-exit")

            hy2_users, vless_users, stat_users, relay_routes = _build_vm_users_lists(
                reg,
                vm_id=vid,
                fallback_hy2_pwd=hy2_pwd,
                fallback_vless_uuid=vless_uuid,
                warp_user_uuid=warp_user_uuid,
            )
            config = _build_vm_singbox_config(
                hy2_users=hy2_users,
                vless_users=vless_users,
                stat_users=stat_users,
                srv_mbps=srv_mbps,
                hy2_sni=vinfo.get("hy2_sni") or DEFAULT_HY2_SNI,
                cert_path="/etc/sing-box/hy2_server.crt",
                key_path="/etc/sing-box/hy2_server.key",
                need_vless=need_vless,
                container_port=vless_listen_port,
                vless_sni=sni,
                vless_priv_key=priv_key,
                vless_short_id=short_id,
                warp_ep=warp_ep,
                warp_user_uuid=warp_user_uuid,
                relay_routes=relay_routes,
                hy2_listen_ports=hy2_listen_ports,
            )
            _apply_and_restart_remote_singbox(ssh, config, init_sys=init_sys)
            relay_info = f" & {len(relay_routes)} 个服务端转发出口" if relay_routes else ""
            print(f"  -> 已写入 {len(hy2_users)} 个 Hy2 账号" + (f" & {len(vless_users)} 个 VLESS 账号" if need_vless else "") + f"{relay_info}并触发平滑重启")
        finally:
            ssh.close()
        _verify_remote_singbox_alive(host_ip, ssh_port, username=ssh_user, ssh_key_path=ssh_key, init_sys=init_sys)

    print("\n[*] 正在加密同步最新一人一密凭据与流量看板至 Cloudflare 门户 Worker...")
    return sync_to_portal(reg)


def _mask_kv_token_key(kv_key: str) -> str:
    raw = str(kv_key or "")
    if raw.startswith("token:"):
        return f"token:{_mask_secret(raw[6:], 4, 2)}"
    return _mask_secret(raw, 4, 2)


def audit_portal_and_vms(api_key: str = None, reset_kv_token: str = None, reset_traffic: str = None) -> None:
    """本地一键巡检：(可选) 独角鲸云余额与实例健康度 + 已纳管节点台账 + PORTAL_KV 白名单防泄露与单账号月流量审计。"""
    from datetime import datetime, timezone
    key = api_key or get_secret("NARWHAL_API_KEY")
    _, portal_host = _get_portal_domain_pair()
    month_key = _current_cst_month()

    print("=" * 70)
    print(" 🛡️ Sharizilla-NatNet 节点资产与 Cloudflare PORTAL_KV 安全审计")
    print("=" * 70)

    if key:
        try:
            me = api_call("/user/me", api_key=key)
            vms_res = api_call("/vms", api_key=key)
            me_data = me.get("data") or {}
            bal = float(me_data.get("available_balance") or 0)
            vms = (vms_res.get("data") or {}).get("vms", []) if vms_res.get("code") == 0 else []
            monthly_cost = sum(float(v.get("price_monthly") or 0) for v in vms)
            months_left = (bal / monthly_cost) if monthly_cost > 0 else 999
            warn = " ⚠️ 余额不足 2 个月，请及时充值！" if months_left < 2 else ""
            totp_ok = bool(d_totp := (me_data.get("two_factor_enabled") or me_data.get("has_totp")))
            totp_str = "🟢 TOTP/2FA 已开启" if totp_ok else "⚠️ 账号未开启 TOTP 2FA"
            print(f"💰 独角鲸云余额: ${bal:.2f} USD | 月总账单: ${monthly_cost:.2f}/月 | 预计可续费: {months_left:.1f} 期{warn}")
            print(f"🔐 账号安全状态: {totp_str}")
            print("-" * 70)
            for v in vms:
                status = (v.get("status") or "unknown").upper()
                icon = "🟢" if status == "RUNNING" else "🔴"
                used_gb = (float(v.get("traffic_in_bytes") or 0) + float(v.get("traffic_out_bytes") or 0)) / (1024 ** 3)
                limit_gb = v.get("monthly_traffic_gb") or 0
                ram_used = v.get("ram_used_mb") if v.get("ram_used_mb") is not None else "?"
                exp = datetime.fromtimestamp(v["expires_at"]).strftime("%Y-%m-%d") if v.get("expires_at") else "N/A"
                print(
                    f"  {icon} [Narwhal] {v.get('machine_name')} ({v.get('id')[:8]}) | {v.get('machine_entry_host')} | "
                    f"内存 {ram_used}/{v.get('ram_mb')}MB | 流量 {used_gb:.2f}/{limit_gb}GB | 到期 {exp}"
                )
        except Exception as exc:
            print(f"⚠️ 独角鲸云 API 巡检跳过/异常: {exc}")
    else:
        print("ℹ️ 未配置 NARWHAL_API_KEY (通用 SSH 模式)，跳过独角鲸云账单查询，直接审计门户与本地节点。")
    reg = load_registry()
    whitelist = reg.get("whitelist", {})
    accounts = reg.get("accounts", {})
    vms_meta = {str(fid)[:8]: info.get("label") or str(fid)[:8] for fid, info in (reg.get("vms") or {}).items()}

    if reset_kv_token:
        print("\n" + "-" * 70)
        if reset_kv_token.lower() == "all":
            kv_keys, list_err = _list_portal_kv_token_keys()
            if list_err:
                print(f"⚠️ 读取 PORTAL_KV key 列表失败 ({list_err})，仅清理已知白名单记录")
                kv_keys = []
            targets = sorted(set(kv_keys or []) | {f"token:{tk}" for tk in whitelist})
        else:
            targets = [f"token:{reset_kv_token}"]
        for kv_key in targets:
            code, _ = _cf_kv_request(f"values/{urllib.parse.quote(kv_key, safe='')}", method="DELETE")
            masked_kv = _mask_kv_token_key(kv_key)
            if code in (200, 404):
                print(f"🧹 已清理 KV 访问审计记录: {masked_kv} (HTTP {code})")
            else:
                print(f"⚠️ 清理 KV 记录异常: {masked_kv} (HTTP {code})")

    relay_pools = reg.get("relay_pools") or {}
    pool_exit_lookup = {}
    for pid, pcfg in relay_pools.items():
        entry_short = str(pcfg.get("entry_vm_id") or "")[:8]
        for ex in (pcfg.get("exits") or []):
            ek = str(ex.get("key") or "")
            if entry_short and ek:
                pool_exit_lookup[(entry_short, ek)] = (pid, ex.get("title") or ek)

    # 读取或重置按节点分键的本月流量统计 (traffic:node:*)
    traffic_keys, t_err = _list_portal_kv_keys("traffic:node:")
    node_ids = sorted(set(vms_meta.keys()) | {k.replace("traffic:node:", "", 1) for k in (traffic_keys or [])})
    if reset_traffic:
        print("\n" + "-" * 70)
        for nid in node_ids:
            kv_key = f"traffic:node:{nid}"
            c, raw = _cf_kv_request(f"values/{urllib.parse.quote(kv_key, safe='')}")
            if c != 200:
                continue
            try:
                rec = json.loads(raw)
            except Exception:
                continue
            mb = (rec.get("months") or {}).get(month_key)
            if not isinstance(mb, dict):
                continue
            if reset_traffic.lower() == "all":
                rec["months"][month_key] = {}
                wc, _ = _cf_kv_put_json(kv_key, rec)
                print(f"🧹 已清零节点 {vms_meta.get(nid, nid)} ({nid}) {month_key} 全部流量 (HTTP {wc})")
            elif reset_traffic.startswith("pool:"):
                pid_target = reset_traffic.split(":", 1)[1]
                del_keys = [k for k in list(mb.keys()) if "." in k and pool_exit_lookup.get((nid, k.split(".", 1)[1]), (None,))[0] == pid_target]
                if del_keys:
                    for k in del_keys:
                        del mb[k]
                    wc, _ = _cf_kv_put_json(kv_key, rec)
                    print(f"🧹 已清零节点 {vms_meta.get(nid, nid)} ({nid}) 落地池 [{pid_target}] {len(del_keys)} 条记录 (HTTP {wc})")
            else:
                del_keys = [k for k in list(mb.keys()) if k == reset_traffic or k.startswith(f"{reset_traffic}.")]
                if del_keys:
                    for k in del_keys:
                        del mb[k]
                    wc, _ = _cf_kv_put_json(kv_key, rec)
                    print(f"🧹 已清零节点 {vms_meta.get(nid, nid)} ({nid}) 账号 [{reset_traffic}] {month_key} 流量 (HTTP {wc})")

    known_uids = {acc.get("uid") for acc in accounts.values() if acc.get("uid")}
    node_records = {}
    user_traffic = {}
    pool_usage = {pid: {"up": 0, "down": 0, "by_exit": {}} for pid in relay_pools}
    for nid in node_ids:
        c, raw = _cf_kv_request(f"values/{urllib.parse.quote(f'traffic:node:{nid}', safe='')}")
        if c != 200:
            continue
        try:
            rec = json.loads(raw)
        except Exception:
            continue
        node_records[nid] = rec
        mb = (rec.get("months") or {}).get(month_key) or {}
        for uid_key, uv in mb.items():
            up = int(uv.get("up") or 0)
            dn = int(uv.get("down") or 0)
            base_uid = uid_key
            pool_match = None
            retired_exit = False
            if "." in uid_key:
                cand_base, cand_exit = uid_key.split(".", 1)
                pool_match = pool_exit_lookup.get((nid, cand_exit))
                if pool_match:
                    base_uid = cand_base
                elif cand_base in known_uids:
                    base_uid = cand_base
                    retired_exit = True
            ut = user_traffic.setdefault(base_uid, {"up": 0, "down": 0, "by_node": {}, "by_pool": {}})
            ut["up"] += up
            ut["down"] += dn
            if pool_match:
                pid, exit_title = pool_match
                pu_u, pu_d = ut["by_pool"].get(pid, (0, 0))
                ut["by_pool"][pid] = (pu_u + up, pu_d + dn)
                pool_usage[pid]["up"] += up
                pool_usage[pid]["down"] += dn
                ex_u, ex_d = pool_usage[pid]["by_exit"].get(exit_title, (0, 0))
                pool_usage[pid]["by_exit"][exit_title] = (ex_u + up, ex_d + dn)
            elif retired_exit:
                rk = f"{nid}:retired"
                vms_meta.setdefault(rk, "已下线落地")
                bn_u, bn_d = ut["by_node"].get(rk, (0, 0))
                ut["by_node"][rk] = (bn_u + up, bn_d + dn)
            else:
                bn_u, bn_d = ut["by_node"].get(nid, (0, 0))
                ut["by_node"][nid] = (bn_u + up, bn_d + dn)

    print("\n" + "=" * 70)
    print(f" 📊 {portal_host} 账号独立流量统计与防泄露审计 (统计月: {month_key})")
    print("=" * 70)
    if node_ids:
        for nid in node_ids:
            rec = node_records.get(nid) or {}
            mb = (rec.get("months") or {}).get(month_key) or {}
            n_up = sum(int(v.get("up") or 0) for v in mb.values())
            n_dn = sum(int(v.get("down") or 0) for v in mb.values())
            upd = rec.get("updated_at") or "尚无流量上报"
            print(
                f"  📡 节点 {vms_meta.get(nid, nid)} ({nid}): 本月总计 {_format_traffic_bytes(n_up + n_dn)} "
                f"(↑ {_format_traffic_bytes(n_up)} / ↓ {_format_traffic_bytes(n_dn)}) | 最后上报: {upd}"
            )
        for pid, pcfg in relay_pools.items():
            pu = pool_usage.get(pid) or {"up": 0, "down": 0, "by_exit": {}}
            quota_gb = float(pcfg.get("quota_gb") or 100)
            quota_bytes = quota_gb * (1024 ** 3)
            used_bytes = pu["up"] + pu["down"] + int(pcfg.get("offset_bytes") or 0)
            remain_bytes = max(0.0, quota_bytes - used_bytes)
            exit_parts = [
                f"{et}:{_format_traffic_bytes(eu + ed)}"
                for et, (eu, ed) in pu["by_exit"].items()
                if (eu + ed) > 0
            ]
            exit_str = f" | 分地区: {', '.join(exit_parts)}" if exit_parts else ""
            print(
                f"  🌐 共享池 [{pcfg.get('label', pid)}]: 已用 {_format_traffic_bytes(used_bytes)} / {quota_gb:.0f} GB "
                f"(剩余 {_format_traffic_bytes(remain_bytes)} · 每月{int(pcfg.get('reset_day') or 1)}号重置){exit_str}"
            )
        print("-" * 70)

    now_ts = datetime.now(timezone.utc).timestamp()
    sorted_wl = sorted(
        whitelist.items(),
        key=lambda kv: (0 if _is_admin_label(kv[1]) else 1),
    )
    for tk, label in sorted_wl:
        tk_masked = _mask_secret(tk, 4, 2)
        uid = (accounts.get(tk) or {}).get("uid", "")
        uid_tag = f"[{uid}] " if uid else ""
        ut = user_traffic.get(uid) or {"up": 0, "down": 0, "by_node": {}, "by_pool": {}}
        u_total = ut["up"] + ut["down"]
        node_parts = [
            f"{vms_meta.get(nid, nid)}:{_format_traffic_bytes(u + d)}"
            for nid, (u, d) in sorted(ut["by_node"].items())
            if (u + d) > 0
        ]
        for pid, (pu_u, pu_d) in sorted((ut.get("by_pool") or {}).items()):
            if (pu_u + pu_d) > 0:
                p_lbl = (relay_pools.get(pid) or {}).get("label") or pid
                node_parts.append(f"{p_lbl}:{_format_traffic_bytes(pu_u + pu_d)}")
        node_str = f" | 分项: {', '.join(node_parts)}" if node_parts else ""
        traffic_line = (
            f"      └─ 本月流量: {_format_traffic_bytes(u_total)} "
            f"(↑ {_format_traffic_bytes(ut['up'])} / ↓ {_format_traffic_bytes(ut['down'])}){node_str}"
        )

        code, body = _cf_kv_request(f"values/token:{tk}")
        if code == 404:
            print(f"🟢 {uid_tag}{label:<14} ({tk_masked}) | 24h: 0 IP/0段 | 累计 0 次 | 未访问/已重置")
            print(traffic_line)
            continue
        if code != 200:
            print(f"⚠️ {uid_tag}{label:<14} ({tk_masked}) | KV 读取失败: HTTP {code}")
            print(traffic_line)
            continue
        stats = json.loads(body)
        count = stats.get("count", 0)
        ips = stats.get("ips") or {}
        last_seen = stats.get("last_seen", "N/A")

        parsed_entries = []
        for ip, info in ips.items():
            ts = 0.0
            ls = info.get("last_seen") or ""
            if ls:
                try:
                    ts = datetime.fromisoformat(ls.replace("Z", "+00:00")).timestamp()
                except Exception:
                    ts = 0.0
            parsed_entries.append((ts, ip, info))
        parsed_entries.sort(key=lambda x: x[0], reverse=True)

        ips_24h = [x for x in parsed_entries if x[0] > 0 and (now_ts - x[0]) <= 86400]
        ips_7d = [x for x in parsed_entries if x[0] > 0 and (now_ts - x[0]) <= 7 * 86400]
        subnets_24h = len({_subnet_prefix(x[1]) for x in ips_24h})
        non_cn_7d = [x for x in ips_7d if str(x[2].get("country", "CN")).upper() != "CN"]

        if len(ips_24h) >= 8 or subnets_24h >= 6 or len(non_cn_7d) >= 3:
            risk = "🔴 极高危"
        elif len(ips_24h) >= 5 or subnets_24h >= 4 or len(non_cn_7d) >= 1:
            risk = "🟡 重点关注"
        else:
            risk = "🟢 正常自用"

        ip_summary = ", ".join(
            f"{ip}({info.get('country', 'CN')}:{info.get('count', 0)})"
            for _, ip, info in parsed_entries[:5]
        )
        if len(parsed_entries) > 5:
            ip_summary += f" ...共{len(parsed_entries)}个"
        extra_flag = f" [含7d境外IP:{non_cn_7d[0][2].get('country')}]" if non_cn_7d else ""
        print(
            f"{risk} {uid_tag}{label:<12} ({tk_masked}) | 24h: {len(ips_24h)} IP/{subnets_24h}段 | "
            f"7d: {len(ips_7d)} IP | 累计 {count} 次{extra_flag} | 最后活跃: {last_seen}"
        )
        print(traffic_line)
        if ip_summary:
            print(f"      └─ 来源 IP: {ip_summary}")

    # 巡检 PORTAL_KV 是否存在已脱离白名单的孤儿 token:* 记录
    live_kv_keys, kv_list_err = _list_portal_kv_token_keys()
    if kv_list_err:
        print(f"⚠️ 孤儿 KV 键扫描失败 ({kv_list_err})")
    else:
        expected_keys = {f"token:{tk}" for tk in whitelist}
        orphans = sorted(k for k in (live_kv_keys or []) if k not in expected_keys)
        if orphans:
            masked_orphans = ", ".join(_mask_kv_token_key(k) for k in orphans)
            print(f"⚠️ 检测到 {len(orphans)} 条 PORTAL_KV 孤儿记录 (不在白名单): {masked_orphans}")
            print("   建议执行: python natnet.py audit --reset-kv all")
        else:
            print(
                f"🟢 PORTAL_KV 卫生检查通过: token 记录 {len(live_kv_keys or [])} 条（零孤儿）, "
                f"流量节点键 {len(traffic_keys or [])} 条"
            )
    print("=" * 70)




def main():
    parser = argparse.ArgumentParser(description="Sharizilla-NatNet 节点部署与 Cloudflare 门户同步引擎")
    parser.add_argument("vm_id", nargs="?", default=None, help="独角鲸云实例 UUID")
    parser.add_argument("--sync-portal", action="store_true", help="将本地 nodes_registry.json 同步至 Cloudflare 门户")
    parser.add_argument("--sync-users", action="store_true", help="将一人一密多用户配置同步到全部已纳管小鸡并更新门户")
    parser.add_argument("--api-key", default=None, help="Narwhal API Key")
    parser.add_argument("--password", default=None, help="SSH root 密码")
    parser.add_argument("--sni", default=DEFAULT_SNI, help="海外落地 REALITY 伪装域名")
    parser.add_argument("--label", default=None, help="自定义节点名称 (如 '🇯🇵 日本')")
    parser.add_argument("--container-port", type=int, default=DEFAULT_CONTAINER_PORT, help="容器内监听端口 (默认 443)")
    parser.add_argument("--hy2-rate-limit", type=int, default=100, help="Hysteria 2 速率上限 Mbps")
    parser.add_argument("--client-down-limit", type=int, default=None, help="客户端声明下行速率上限 Mbps")
    parser.add_argument("--enable-vless-exit", action="store_true", help="启用海外链式中转落地 VLESS-Reality 引擎")
    parser.add_argument("--rotate-keys", action="store_true", help="强制轮换节点密码与密钥对")
    args = parser.parse_args()

    if args.sync_users:
        sync_all_nodes_users(api_key=args.api_key)
        return
    if args.sync_portal:
        sync_to_portal()
        return
    if not args.vm_id:
        parser.error("请提供实例 UUID，或使用顶层入口 `python natnet.py --help`")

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


if __name__ == "__main__":
    main()

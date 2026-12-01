#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Cloudflare Worker Private Subscription Gateway Sync Engine (update_worker_portal.py)
Part of Sharizilla-NatNet.

Features:
1. Dynamically reads project `nodes_registry.json`, supporting pure Hysteria 2 multi-port hopping direct entries
   and overseas cross-region detour chains (VLESS-Reality TCP & Hysteria 2 UDP fallback + optional Zero Trust WARP IPv6).
2. Multi-client modern subscription endpoints:
   - /sing-box.json        : sing-box 1.14.0+ rule-based split-tunneling with modern FakeIP & 3-subnet clean CF portal failover
   - /sing-box-global.json : Admin-only 100% global takeover profile
   - /clash.yaml           : Clash Verge Rev / Mihomo zero-leak split DNS & rule config
   - /shadowrocket.yaml    : Native iOS Shadowrocket proxies YAML (supports Hy2 port-hopping + dialer-proxy chains)
   - /sub.txt              : Universal Base64 direct URI feed (auto-switches to YAML on Shadowrocket UA)
   - /admin                : HMAC-authenticated per-user monthly traffic & anti-leak IP audit dashboard
   - POST /api/metrics     : Zero-daemon node traffic delta ingestion with HMAC-SHA256 replay protection
3. Zero-plaintext Worker source: sensitive configs (ADMIN_KEY, REPORT_SECRET, WHITELIST_JSON, NODES_JSON, ACCOUNTS_JSON)
   are injected as Cloudflare Encrypted `secret_text` bindings (with UTF-8 safe 4.5KB auto-chunking).
"""

import base64
import json
import os
import sys
import urllib.parse
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common_env import get_registry_path, get_secret, http_request_with_fallback, upsert_env_vars
from cf_edge import ensure_kv_namespace, ensure_worker_custom_domain_and_lockdown, resolve_zone_and_account

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

# Public Cloudflare Anycast edge IPs across three distinct prefixes to prevent single-IP blackhole deadlocks under TUN
DEFAULT_PORTAL_DIRECT_IPS = ["172.67.218.10", "162.159.135.42", "104.18.32.7"]
DEFAULT_WHITELIST_MAP = {}
_PROXY_STATE = {}


WORKER_JS_TEMPLATE = r"""// 运行时敏感配置优先从 Cloudflare Worker Encrypted Secrets (env.*) 读取，源码不留存明文凭据
const FALLBACK_WHITELIST_MAP = __WHITELIST_JSON__;

const FALLBACK_ADMIN_KEY = __ADMIN_KEY_JSON__;

const FALLBACK_REPORT_SECRET = __REPORT_SECRET_JSON__;

const FALLBACK_NODES = __NODES_JSON__;

const FALLBACK_ACCOUNTS_MAP = __ACCOUNTS_JSON__;

const FALLBACK_VMS_META = __VMS_META_JSON__;

const FALLBACK_RELAY_POOLS_META = __RELAY_POOLS_META_JSON__;

function safeParseJson(raw, fallback) {
  if (!raw || typeof raw !== "string") return fallback;
  try {
    return JSON.parse(raw);
  } catch (e) {
    return fallback;
  }
}

function readSecretText(env, baseKey) {
  const direct = env?.[baseKey];
  if (typeof direct === "string" && direct.length > 0) return direct;
  const parts = [];
  for (let i = 0; i < 24; i++) {
    const part = env?.[`${baseKey}_${i}`];
    if (typeof part !== "string" || part.length === 0) break;
    parts.push(part);
  }
  return parts.length > 0 ? parts.join("") : "";
}

function getRuntimeConfig(env) {
  const whitelistMap = safeParseJson(readSecretText(env, "WHITELIST_JSON"), FALLBACK_WHITELIST_MAP) || {};
  const adminKey = (typeof env?.ADMIN_KEY === "string" && env.ADMIN_KEY.length > 0)
    ? env.ADMIN_KEY
    : FALLBACK_ADMIN_KEY;
  const reportSecret = (typeof env?.REPORT_SECRET === "string" && env.REPORT_SECRET.length > 0)
    ? env.REPORT_SECRET
    : FALLBACK_REPORT_SECRET;
  const nodes = safeParseJson(readSecretText(env, "NODES_JSON"), FALLBACK_NODES);
  const accountsMap = safeParseJson(readSecretText(env, "ACCOUNTS_JSON"), FALLBACK_ACCOUNTS_MAP) || {};
  const vmsMeta = safeParseJson(readSecretText(env, "VMS_META_JSON"), FALLBACK_VMS_META) || {};
  const relayPoolsMeta = safeParseJson(readSecretText(env, "RELAY_POOLS_META_JSON"), FALLBACK_RELAY_POOLS_META) || {};
  return {
    whitelistMap,
    adminKey,
    reportSecret,
    nodes: Array.isArray(nodes) ? nodes : [],
    accountsMap,
    vmsMeta,
    relayPoolsMeta
  };
}

function resolveNodesForToken(nodes = [], token = "", accountsMap = {}, isAdminUser = false) {
  const visibleNodes = (Array.isArray(nodes) ? nodes : []).filter(n => !n?.admin_only || isAdminUser);
  const acc = (token && accountsMap && Object.prototype.hasOwnProperty.call(accountsMap, token))
    ? accountsMap[token]
    : null;
  if (!acc) return visibleNodes;
  const hy2Map = acc.hy2_pwds || {};
  const vlessMap = acc.vless_uuids || {};
  return visibleNodes.map(n => {
    const credKey = n?.cred_key || n?.vm_id;
    if (!credKey) return n;
    const isWarp = /warp/i.test(String(n.id || "") + " " + String(n.title || ""));
    if (n.type === "hysteria2" && hy2Map[credKey]) {
      return { ...n, password: hy2Map[credKey] };
    }
    if (n.type === "vless" && !isWarp && n?.vm_id && vlessMap[n.vm_id]) {
      return { ...n, uuid: vlessMap[n.vm_id] };
    }
    return n;
  });
}

const ALLOWED_PATHS = new Set(["/", "/index.html", "/sub.txt", "/shadowrocket.yaml", "/sing-box.json", "/sing-box-global.json", "/clash.yaml", "/admin", "/admin/reset", "/ping", "/api/metrics"]);

const PORTAL_DIRECT_HOSTS = ["__CUSTOM_HOSTNAME__"];
const PORTAL_DIRECT_IPS = __PORTAL_DIRECT_IPS_JSON__;

function buildPortalPredefinedHosts() {
  const map = {};
  for (const h of PORTAL_DIRECT_HOSTS) {
    map[h] = PORTAL_DIRECT_IPS;
  }
  return map;
}

const PUBLIC_DIRECT_BYPASS_DOMAINS = [
  "__ROOT_DOMAIN__",
  "msftconnecttest.com",
  "msftncsi.com",
  "ntp.org.cn",
  "pool.ntp.org",
  "time.windows.com",
  "time.apple.com",
  "time.cloudflare.com"
];

const LOCAL_BYPASS_DOMAINS = [
  "local",
  "lan",
  "arpa"
];

const DIRECT_BYPASS_DNS_DOMAINS = [
  ...PUBLIC_DIRECT_BYPASS_DOMAINS,
  ...LOCAL_BYPASS_DOMAINS
];

const GOOGLE_FORCE_PROXY_DOMAINS = [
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
  "recaptcha.net"
];

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "X-Robots-Tag": "noindex, nofollow"
};

const HTML_SECURITY_HEADERS = {
  ...SECURITY_HEADERS,
  "Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"
};

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function maskToken(tk) {
  const s = String(tk ?? "");
  if (s.length <= 6) return "***";
  return s.slice(0, 4) + "****" + s.slice(-2);
}

function isAdminIdentity(identity) {
  return /管理员|admin/i.test(String(identity || ""));
}

function utf8ToBase64(str) {
  const bytes = new TextEncoder().encode(String(str ?? ""));
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function toUrlSafeBase64(str) {
  return utf8ToBase64(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function buildSubscriptionHeaders(profileTitle, filename, contentType, extraHeaders = {}) {
  return {
    ...SECURITY_HEADERS,
    "Content-Type": contentType,
    "Cache-Control": "no-cache, no-store, must-revalidate",
    "profile-title": `base64:${utf8ToBase64(profileTitle)}`,
    "profile-update-interval": "24",
    "profile-web-page-url": "https://__CUSTOM_HOSTNAME__/",
    "Content-Disposition": `attachment; filename="${filename}"; filename*=UTF-8''${encodeURIComponent(filename)}`,
    ...extraHeaders
  };
}

function getCookieValue(cookieHeader, name) {
  if (!cookieHeader) return null;
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const m = cookieHeader.match(new RegExp("(?:^|;\\s*)" + escaped + "=([^;]+)"));
  return m ? m[1] : null;
}

async function sha256Hex(text) {
  const data = new TextEncoder().encode(String(text ?? ""));
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

async function hmacSha256Hex(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(String(secret ?? "")),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(String(message ?? "")));
  return Array.from(new Uint8Array(sig))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function timingSafeEqualStr(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function formatSingleNodeLink(n) {
  if (n.detour) {
    return null; // 标准单节点 URI 协议不支持跨协议链式 detour，避免在 v2rayN/小火箭中生成裸连死节点
  }
  if (n.type === "hysteria2") {
    const mportParam = n.ports ? `mport=${n.ports}&` : "";
    const pinParam = n.cert_sha256 ? `insecure=0&pinSHA256=${n.cert_sha256}` : "insecure=1";
    return `hysteria2://${n.password}@${n.server}:${n.port}?${mportParam}${pinParam}&sni=${n.sni}#${encodeURIComponent(n.title)}`;
  }
  let link = `vless://${n.uuid}@${n.server}:${n.port}?encryption=none&security=reality&sni=${n.sni}&fp=chrome&pbk=${n.pbk}&sid=${n.sid}&type=${n.network || "tcp"}&uot=1`;
  if (n.flow) link += `&flow=${n.flow}`;
  link += `#${encodeURIComponent(n.title)}`;
  return link;
}

function getDirectUriLinks(nodes) {
  const links = [];
  for (const n of nodes) {
    const uri = formatSingleNodeLink(n);
    if (uri) links.push(uri);
  }
  return links;
}

function buildSingboxNodeOutbound(n) {
  if (n.type === "hysteria2") {
    const tlsCfg = {
      enabled: true,
      server_name: n.sni || "bing.com",
      insecure: n.spki_sha256 ? false : (n.insecure !== false)
    };
    if (n.spki_sha256) {
      tlsCfg.certificate_public_key_sha256 = [n.spki_sha256];
    }
    const ob = {
      type: "hysteria2",
      tag: n.title,
      server: n.server,
      server_port: n.port,
      password: n.password,
      tls: tlsCfg
    };
    if (Array.isArray(n.singbox_ports) && n.singbox_ports.length > 0) {
      ob.server_ports = n.singbox_ports;
      ob.hop_interval = n.hop_interval || "30s";
    }
    if (Number(n.up_mbps) > 0 && Number(n.down_mbps) > 0) {
      ob.up_mbps = Number(n.up_mbps);
      ob.down_mbps = Number(n.down_mbps);
    }
    if (n.detour) ob.detour = n.detour;
    return ob;
  }

  const ob = {
    type: "vless",
    tag: n.title,
    server: n.server,
    server_port: n.port,
    uuid: n.uuid,
    network: n.network || "tcp",
    packet_encoding: "xudp",
    tcp_keep_alive_interval: "15s",
    tls: {
      enabled: true,
      server_name: n.sni,
      utls: { enabled: true, fingerprint: "chrome" },
      reality: {
        enabled: true,
        public_key: n.pbk,
        short_id: n.sid
      }
    }
  };
  if (n.flow && !n.detour) ob.flow = n.flow;
  if (n.detour) ob.detour = n.detour;
  return ob;
}

function partitionNodeGroups(nodes = [], poolStats = {}) {
  const primaryNodes = [];
  const groupMap = new Map();
  for (const n of nodes) {
    if (n?.group) {
      const gName = String(n.group);
      if (!groupMap.has(gName)) {
        groupMap.set(gName, { groupName: gName, poolId: n.pool || "", nodes: [] });
      }
      groupMap.get(gName).nodes.push(n);
    } else {
      primaryNodes.push(n);
    }
  }
  const groups = [];
  for (const g of groupMap.values()) {
    const pStat = g.poolId ? poolStats?.[g.poolId] : null;
    groups.push({
      ...g,
      infoTag: pStat?.infoTag || ""
    });
  }
  return { primaryNodes, groups };
}

function buildSingboxGroupedOutbounds(nodes = [], poolStats = {}, defaultPrimaryTag = null) {
  const { primaryNodes, groups } = partitionNodeGroups(nodes, poolStats);
  const nodeOutbounds = nodes.map(buildSingboxNodeOutbound);
  const primaryTags = primaryNodes.map(n => n.title);
  const groupTags = groups.map(g => g.groupName);
  const mainRefs = [...primaryTags, ...groupTags];
  const selectorOutbounds = mainRefs.length > 0 ? [...mainRefs, "direct"] : ["direct"];

  const mainSelector = {
    type: "selector",
    tag: "🚀 节点选择",
    outbounds: selectorOutbounds
  };
  if (defaultPrimaryTag && selectorOutbounds.includes(defaultPrimaryTag)) {
    mainSelector.default = defaultPrimaryTag;
  }

  const groupSelectors = [];
  const infoBlockOutbounds = [];
  for (const g of groups) {
    const memberTags = g.nodes.map(n => n.title);
    const outList = g.infoTag ? [...memberTags, g.infoTag] : [...memberTags];
    const gSel = {
      type: "selector",
      tag: g.groupName,
      outbounds: outList
    };
    if (memberTags.length > 0) gSel.default = memberTags[0];
    groupSelectors.push(gSel);
    if (g.infoTag) {
      infoBlockOutbounds.push({ type: "block", tag: g.infoTag });
    }
  }

  return [
    mainSelector,
    ...groupSelectors,
    ...nodeOutbounds,
    ...infoBlockOutbounds,
    {
      type: "direct",
      tag: "direct-portal",
      connect_timeout: "2s",
      domain_resolver: {
        server: "dns-portal",
        strategy: "ipv4_only"
      }
    },
    { type: "direct", tag: "direct" }
  ];
}

function generateSingboxJson(nodes = [], poolStats = {}) {
  const outbounds = buildSingboxGroupedOutbounds(nodes, poolStats, null);

  const cfg = {
    log: { level: "warn" },
    experimental: {
      cache_file: {
        enabled: true,
        store_fakeip: true
      }
    },
    http_clients: [
      {
        tag: "rule-set-client",
        detour: "🚀 节点选择"
      }
    ],
    dns: {
      servers: [
        { tag: "dns-remote", type: "tls", server: "8.8.8.8", detour: "🚀 节点选择" },
        { tag: "dns-direct", type: "https", server: "223.5.5.5", path: "/dns-query" },
        { tag: "dns-portal", type: "hosts", predefined: buildPortalPredefinedHosts() },
        { tag: "dns-local", type: "local" },
        { tag: "dns-fakeip", type: "fakeip", inet4_range: "198.18.0.0/15" }
      ],
      rules: [
        {
          query_type: ["AAAA", "HTTPS", "SVCB"],
          action: "predefined",
          rcode: "NOERROR"
        },
        {
          domain_suffix: LOCAL_BYPASS_DOMAINS,
          server: "dns-local"
        },
        {
          domain: PORTAL_DIRECT_HOSTS,
          query_type: ["A"],
          action: "route",
          server: "dns-fakeip",
          rewrite_ttl: 1
        },
        {
          domain: PORTAL_DIRECT_HOSTS,
          server: "dns-portal"
        },
        {
          domain_suffix: PUBLIC_DIRECT_BYPASS_DOMAINS,
          server: "dns-direct"
        },
        {
          domain_suffix: GOOGLE_FORCE_PROXY_DOMAINS,
          query_type: ["A"],
          action: "route",
          server: "dns-fakeip",
          rewrite_ttl: 1
        },
        {
          domain_suffix: GOOGLE_FORCE_PROXY_DOMAINS,
          server: "dns-remote"
        },
        {
          rule_set: "geosite-category-ads-all",
          action: "predefined",
          rcode: "REFUSED"
        },
        {
          rule_set: "geosite-cn",
          server: "dns-direct"
        },
        {
          rule_set: "geosite-geolocation-!cn",
          query_type: ["A"],
          action: "route",
          server: "dns-fakeip",
          rewrite_ttl: 1
        },
        {
          rule_set: "geosite-geolocation-!cn",
          server: "dns-remote"
        },
        {
          query_type: ["A"],
          action: "route",
          server: "dns-fakeip",
          rewrite_ttl: 1
        }
      ],
      final: "dns-remote",
      strategy: "ipv4_only"
    },
    inbounds: [
      {
        type: "tun",
        tag: "tun-in",
        address: ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
        mtu: 1300,
        auto_route: true,
        strict_route: true,
        route_exclude_address: [
          "224.0.0.0/4",
          "255.255.255.255/32",
          "ff00::/8"
        ],
        stack: "system"
      },
      {
        type: "mixed",
        tag: "mixed-in",
        listen: "127.0.0.1",
        listen_port: 2080
      }
    ],
    outbounds: outbounds,
    route: {
      default_domain_resolver: "dns-direct",
      default_http_client: "rule-set-client",
      rule_set: [
        {
          tag: "geosite-category-ads-all",
          type: "remote",
          format: "binary",
          url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
          update_interval: "24h"
        },
        {
          tag: "geosite-cn",
          type: "remote",
          format: "binary",
          url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
          update_interval: "24h"
        },
        {
          tag: "geosite-geolocation-!cn",
          type: "remote",
          format: "binary",
          url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-!cn.srs",
          update_interval: "24h"
        },
        {
          tag: "geoip-cn",
          type: "remote",
          format: "binary",
          url: "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
          update_interval: "24h"
        }
      ],
      rules: [
        { action: "sniff", timeout: "1s" },
        { protocol: "dns", action: "hijack-dns" },
        { domain: PORTAL_DIRECT_HOSTS, outbound: "direct-portal" },
        { ip_is_private: true, outbound: "direct" },
        { ip_cidr: ["100.64.0.0/10", "223.5.5.5/32", "8.128.0.0/10", "224.0.0.0/4", "255.255.255.255/32", "ff00::/8"], outbound: "direct" },
        { domain_suffix: DIRECT_BYPASS_DNS_DOMAINS, outbound: "direct" },
        { domain_suffix: GOOGLE_FORCE_PROXY_DOMAINS, port: 443, network: "udp", action: "reject" },
        { domain_suffix: GOOGLE_FORCE_PROXY_DOMAINS, outbound: "🚀 节点选择" },
        { rule_set: "geosite-category-ads-all", action: "reject" },
        { rule_set: "geosite-cn", outbound: "direct" },
        { rule_set: "geosite-geolocation-!cn", port: 443, network: "udp", action: "reject" },
        { rule_set: "geosite-geolocation-!cn", outbound: "🚀 节点选择" },
        { action: "resolve", server: "dns-direct", strategy: "ipv4_only" },
        { ip_is_private: true, outbound: "direct" },
        { ip_cidr: ["100.64.0.0/10", "8.128.0.0/10", "224.0.0.0/4", "255.255.255.255/32", "ff00::/8"], outbound: "direct" },
        { rule_set: "geoip-cn", outbound: "direct" },
        { port: 443, network: "udp", action: "reject" }
      ],
      final: "🚀 节点选择",
      auto_detect_interface: true
    }
  };

  return JSON.stringify(cfg, null, 2);
}

function generateSingboxGlobalJson(nodes = [], poolStats = {}) {
  const primaryNodes = nodes.filter(n => !n?.group);
  const primaryTags = primaryNodes.map(n => n.title);
  const defaultWarpTag = primaryTags.find(t => /warp/i.test(String(t || ""))) || primaryTags[0] || "direct";
  const outbounds = buildSingboxGroupedOutbounds(nodes, poolStats, defaultWarpTag);

  const cfg = {
    log: { level: "warn" },
    experimental: {
      cache_file: {
        enabled: true,
        store_fakeip: true
      }
    },
    dns: {
      servers: [
        { tag: "dns-remote", type: "tls", server: "8.8.8.8", detour: "🚀 节点选择" },
        { tag: "dns-direct", type: "https", server: "223.5.5.5", path: "/dns-query" },
        { tag: "dns-portal", type: "hosts", predefined: buildPortalPredefinedHosts() },
        { tag: "dns-local", type: "local" },
        { tag: "dns-fakeip", type: "fakeip", inet4_range: "198.18.0.0/15" }
      ],
      rules: [
        {
          query_type: ["AAAA", "HTTPS", "SVCB"],
          action: "predefined",
          rcode: "NOERROR"
        },
        {
          domain_suffix: LOCAL_BYPASS_DOMAINS,
          server: "dns-local"
        },
        {
          domain: PORTAL_DIRECT_HOSTS,
          query_type: ["A"],
          action: "route",
          server: "dns-fakeip",
          rewrite_ttl: 1
        },
        {
          domain: PORTAL_DIRECT_HOSTS,
          server: "dns-portal"
        },
        {
          domain_suffix: PUBLIC_DIRECT_BYPASS_DOMAINS,
          server: "dns-direct"
        },
        {
          query_type: ["A"],
          action: "route",
          server: "dns-fakeip",
          rewrite_ttl: 1
        }
      ],
      final: "dns-remote",
      strategy: "ipv4_only"
    },
    inbounds: [
      {
        type: "tun",
        tag: "tun-in",
        address: ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
        mtu: 1300,
        auto_route: true,
        strict_route: true,
        route_exclude_address: [
          "224.0.0.0/4",
          "255.255.255.255/32",
          "ff00::/8"
        ],
        stack: "system"
      },
      {
        type: "mixed",
        tag: "mixed-in",
        listen: "127.0.0.1",
        listen_port: 2080
      }
    ],
    outbounds: outbounds,
    route: {
      default_domain_resolver: "dns-direct",
      rules: [
        { action: "sniff", timeout: "1s" },
        { protocol: "dns", action: "hijack-dns" },
        { domain: PORTAL_DIRECT_HOSTS, outbound: "direct-portal" },
        { ip_is_private: true, outbound: "direct" },
        { ip_cidr: ["100.64.0.0/10", "223.5.5.5/32", "224.0.0.0/4", "255.255.255.255/32", "ff00::/8"], outbound: "direct" },
        { domain_suffix: DIRECT_BYPASS_DNS_DOMAINS, outbound: "direct" },
        { port: 443, network: "udp", action: "reject" }
      ],
      final: "🚀 节点选择",
      auto_detect_interface: true
    }
  };

  return JSON.stringify(cfg, null, 2);
}

function buildClashStyleProxyBlocks(nodes = []) {
  return nodes.map(n => {
    if (n.type === "hysteria2") {
      const lines = [
        `  - name: ${JSON.stringify(n.title)}`,
        `    type: hysteria2`,
        `    server: ${n.server}`,
        `    port: ${n.port}`,
      ];
      if (n.ports) {
        lines.push(`    ports: ${JSON.stringify(n.ports)}`);
        lines.push(`    hop-interval: 30`);
      }
      if (Number(n.up_mbps) > 0 && Number(n.down_mbps) > 0) {
        lines.push(`    up: "${Number(n.up_mbps)} Mbps"`);
        lines.push(`    down: "${Number(n.down_mbps)} Mbps"`);
      }
      lines.push(`    password: ${JSON.stringify(n.password)}`);
      lines.push(`    sni: ${n.sni || "bing.com"}`);
      if (n.cert_sha256) {
        lines.push(`    fingerprint: ${JSON.stringify(n.cert_sha256)}`);
        lines.push(`    skip-cert-verify: false`);
      } else {
        lines.push(`    skip-cert-verify: true`);
      }
      if (n.detour) lines.push(`    dialer-proxy: ${JSON.stringify(n.detour)}`);
      return lines.join("\n");
    }
    const lines = [
      `  - name: ${JSON.stringify(n.title)}`,
      `    type: vless`,
      `    server: ${n.server}`,
      `    port: ${n.port}`,
      `    uuid: ${n.uuid}`,
      `    network: ${n.network || "tcp"}`,
      `    udp: true`,
      `    tls: true`,
      `    servername: ${n.sni}`,
      `    client-fingerprint: chrome`,
      `    reality-opts:`,
      `      public-key: ${n.pbk}`,
      `      short-id: ${n.sid}`,
    ];
    if (n.flow && !n.detour) lines.push(`    flow: ${n.flow}`);
    if (n.detour) lines.push(`    dialer-proxy: ${JSON.stringify(n.detour)}`);
    return lines.join("\n");
  }).join("\n");
}

function buildClashInfoProxyBlocks(groups = []) {
  const blocks = [];
  for (const g of groups) {
    if (!g.infoTag) continue;
    blocks.push(
      `  - name: ${JSON.stringify(g.infoTag)}\n` +
      `    type: socks5\n` +
      `    server: 127.0.0.1\n` +
      `    port: 1`
    );
  }
  return blocks.join("\n");
}

function generateShadowrocketYaml(nodes = [], poolStats = {}) {
  const { groups } = partitionNodeGroups(nodes, poolStats);
  const baseBlocks = buildClashStyleProxyBlocks(nodes);
  const infoBlocks = buildClashInfoProxyBlocks(groups);
  const allBlocks = infoBlocks ? `${baseBlocks}\n${infoBlocks}` : baseBlocks;
  return `proxies:\n${allBlocks}\n`;
}

function generateClashYaml(nodes = [], poolStats = {}) {
  const { primaryNodes, groups } = partitionNodeGroups(nodes, poolStats);
  const baseProxyBlocks = buildClashStyleProxyBlocks(nodes);
  const infoProxyBlocks = buildClashInfoProxyBlocks(groups);
  const proxyBlocks = infoProxyBlocks ? `${baseProxyBlocks}\n${infoProxyBlocks}` : baseProxyBlocks;

  const primaryRefLines = primaryNodes.map(n => `      - ${JSON.stringify(n.title)}`);
  const groupRefLines = groups.map(g => `      - ${JSON.stringify(g.groupName)}`);
  const allMainRefs = [...primaryRefLines, ...groupRefLines];
  const selectRefs = allMainRefs.length > 0
    ? `${allMainRefs.join("\n")}\n      - DIRECT`
    : `      - DIRECT`;

  const extraGroupBlocks = groups.map(g => {
    const memberLines = g.nodes.map(n => `      - ${JSON.stringify(n.title)}`);
    if (g.infoTag) memberLines.push(`      - ${JSON.stringify(g.infoTag)}`);
    return `  - name: ${JSON.stringify(g.groupName)}\n    type: select\n    proxies:\n${memberLines.join("\n")}`;
  }).join("\n");
  const proxyGroupsYaml = extraGroupBlocks ? `${selectRefs}\n${extraGroupBlocks}` : selectRefs;
  const clashLocalPolicyLines = LOCAL_BYPASS_DOMAINS.map(
    d => `    "+.${d}": system`
  ).join("\n");
  const clashPublicDirectPolicyLines = PUBLIC_DIRECT_BYPASS_DOMAINS.map(
    d => `    "+.${d}":\n      - https://223.5.5.5/dns-query\n      - https://1.12.12.12/dns-query`
  ).join("\n");
  const clashGooglePolicyLines = GOOGLE_FORCE_PROXY_DOMAINS.map(
    d => `    "+.${d}":\n      - https://8.8.8.8/dns-query\n      - https://1.1.1.1/dns-query`
  ).join("\n");
  const clashGoogleQuicRejectLines = GOOGLE_FORCE_PROXY_DOMAINS.map(
    d => `  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,${d})),REJECT`
  ).join("\n");
  const clashGoogleRuleLines = GOOGLE_FORCE_PROXY_DOMAINS.map(
    d => `  - DOMAIN-SUFFIX,${d},🚀 节点选择`
  ).join("\n");

  const clashPortalHostsLines = PORTAL_DIRECT_HOSTS.map(
    h => `  ${JSON.stringify(h)}:\n` + PORTAL_DIRECT_IPS.map(ip => `    - ${ip}`).join("\n")
  ).join("\n");

  return `port: 7890
socks-port: 7891
mixed-port: 7897
allow-lan: false
mode: rule
log-level: warning
ipv6: false

hosts:
${clashPortalHostsLines}

dns:
  enable: true
  use-hosts: true
  listen: 127.0.0.1:1053
  ipv6: false
  respect-rules: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - "*.lan"
    - "*.local"
    - "*.arpa"
    - "geosite:private"
    - "+.__ROOT_DOMAIN__"
    - "+.msftconnecttest.com"
    - "+.msftncsi.com"
    - "+.ntp.org.cn"
    - "+.pool.ntp.org"
    - "+.time.windows.com"
    - "+.time.apple.com"
    - "+.time.cloudflare.com"
    - "time.*.com"
    - "ntp.*.com"
    - "localhost.ptlogin2.qq.com"
    - "localhost.sec.qq.com"
  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  direct-nameserver:
    - https://223.5.5.5/dns-query
    - https://1.12.12.12/dns-query
  proxy-server-nameserver:
    - https://223.5.5.5/dns-query
    - https://1.12.12.12/dns-query
  nameserver-policy:
${clashLocalPolicyLines}
${clashPublicDirectPolicyLines}
${clashGooglePolicyLines}
    "geosite:cn,private":
      - https://223.5.5.5/dns-query
      - https://1.12.12.12/dns-query
  nameserver:
    - https://8.8.8.8/dns-query
    - https://1.1.1.1/dns-query

proxies:
${proxyBlocks}

proxy-groups:
  - name: "🚀 节点选择"
    type: select
    proxies:
${proxyGroupsYaml}

rules:
  - GEOIP,lan,DIRECT,no-resolve
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve
  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,223.5.5.5/32,DIRECT,no-resolve
  - IP-CIDR,1.12.12.12/32,DIRECT,no-resolve
  - IP-CIDR,8.128.0.0/10,DIRECT,no-resolve
  - IP-CIDR,224.0.0.0/4,DIRECT,no-resolve
  - IP-CIDR,255.255.255.255/32,DIRECT,no-resolve
  - DOMAIN-SUFFIX,__ROOT_DOMAIN__,DIRECT
  - DOMAIN-SUFFIX,local,DIRECT
  - DOMAIN-SUFFIX,lan,DIRECT
  - DOMAIN-SUFFIX,msftconnecttest.com,DIRECT
  - DOMAIN-SUFFIX,msftncsi.com,DIRECT
  - DOMAIN-SUFFIX,arpa,DIRECT
  - DOMAIN-SUFFIX,ntp.org.cn,DIRECT
  - DOMAIN-SUFFIX,pool.ntp.org,DIRECT
  - DOMAIN-SUFFIX,time.windows.com,DIRECT
  - DOMAIN-SUFFIX,time.apple.com,DIRECT
  - DOMAIN-SUFFIX,time.cloudflare.com,DIRECT
${clashGoogleQuicRejectLines}
${clashGoogleRuleLines}
  - GEOSITE,category-ads-all,REJECT
  - GEOSITE,cn,DIRECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(GEOSITE,geolocation-!cn)),REJECT
  - GEOSITE,geolocation-!cn,🚀 节点选择
  - IP-CIDR,8.128.0.0/10,DIRECT
  - GEOIP,CN,DIRECT
  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT
  - MATCH,🚀 节点选择
`;
}

function inferGeoFromTitle(title) {
  const t = String(title || "");
  if (t.includes("日本") || t.includes("🇯🇵") || t.includes("东京")) return { lat: 35.68, lon: 139.77, city: "Tokyo", color: "#10b981", glow: "#34d399", estOffset: 5 };
  if (t.includes("美南") || t.includes("休斯顿") || t.includes("达拉斯")) return { lat: 29.76, lon: -95.37, city: "Houston", color: "#818cf8", glow: "#a5b4fc", estOffset: 125 };
  if (t.includes("硅谷") || t.includes("帕罗奥图") || t.includes("圣何塞") || t.includes("旧金山")) return { lat: 37.44, lon: -122.14, city: "Palo Alto", color: "#818cf8", glow: "#a5b4fc", estOffset: 105 };
  if (t.includes("美西") || t.includes("洛杉矶") || t.includes("西雅图")) return { lat: 34.05, lon: -118.24, city: "Los Angeles", color: "#818cf8", glow: "#a5b4fc", estOffset: 115 };
  if (t.includes("纽约")) return { lat: 40.71, lon: -74.00, city: "New York", color: "#818cf8", glow: "#a5b4fc", estOffset: 130 };
  if (t.includes("美东") || t.includes("弗吉尼亚") || t.includes("🇺🇸")) return { lat: 39.04, lon: -77.49, city: "Virginia", color: "#818cf8", glow: "#a5b4fc", estOffset: 130 };
  if (t.includes("加拿大") || t.includes("多伦多") || t.includes("🇨🇦")) return { lat: 43.65, lon: -79.38, city: "Toronto", color: "#818cf8", glow: "#a5b4fc", estOffset: 135 };
  if (t.includes("台湾") || t.includes("🇹🇼")) return { lat: 25.03, lon: 121.57, city: "Taipei", color: "#22d3ee", glow: "#67e8f9", estOffset: 22 };
  if (t.includes("香港") || t.includes("🇭🇰")) return { lat: 22.32, lon: 114.17, city: "Hong Kong", color: "#10b981", glow: "#34d399", estOffset: 15 };
  if (t.includes("新加坡") || t.includes("🇸🇬")) return { lat: 1.35, lon: 103.82, city: "Singapore", color: "#10b981", glow: "#34d399", estOffset: 35 };
  if (t.includes("曼谷") || t.includes("泰国") || t.includes("🇹🇭")) return { lat: 13.76, lon: 100.50, city: "Bangkok", color: "#22d3ee", glow: "#67e8f9", estOffset: 45 };
  if (t.includes("韩国") || t.includes("🇰🇷")) return { lat: 37.57, lon: 126.98, city: "Seoul", color: "#10b981", glow: "#34d399", estOffset: 20 };
  if (t.includes("瑞典") || t.includes("斯德哥尔摩") || t.includes("🇸🇪")) return { lat: 59.33, lon: 18.07, city: "Stockholm", color: "#a78bfa", glow: "#c4b5fd", estOffset: 150 };
  if (t.includes("英国") || t.includes("伦敦") || t.includes("🇬🇧")) return { lat: 51.51, lon: -0.13, city: "London", color: "#a78bfa", glow: "#c4b5fd", estOffset: 140 };
  if (t.includes("德国") || t.includes("法兰克福") || t.includes("🇩🇪")) return { lat: 50.11, lon: 8.68, city: "Frankfurt", color: "#a78bfa", glow: "#c4b5fd", estOffset: 135 };
  if (t.includes("法国") || t.includes("巴黎") || t.includes("🇫🇷")) return { lat: 48.86, lon: 2.35, city: "Paris", color: "#a78bfa", glow: "#c4b5fd", estOffset: 142 };
  if (t.includes("比利时") || t.includes("布鲁塞尔") || t.includes("🇧🇪")) return { lat: 50.85, lon: 4.35, city: "Brussels", color: "#a78bfa", glow: "#c4b5fd", estOffset: 140 };
  if (t.includes("奥地利") || t.includes("维也纳") || t.includes("🇦🇹")) return { lat: 48.21, lon: 16.37, city: "Vienna", color: "#a78bfa", glow: "#c4b5fd", estOffset: 145 };
  if (t.includes("意大利") || t.includes("米兰") || t.includes("🇮🇹")) return { lat: 45.46, lon: 9.19, city: "Milan", color: "#a78bfa", glow: "#c4b5fd", estOffset: 148 };
  if (t.includes("罗马尼亚") || t.includes("布加勒斯特") || t.includes("🇷🇴")) return { lat: 44.43, lon: 26.10, city: "Bucharest", color: "#a78bfa", glow: "#c4b5fd", estOffset: 155 };
  return { lat: 35.0, lon: 135.0, city: "Edge", color: "#38bdf8", glow: "#7dd3fc", estOffset: 50 };
}

function countNodePorts(n) {
  if (Array.isArray(n.singbox_ports) && n.singbox_ports.length > 0) return n.singbox_ports.length;
  if (n.ports) return String(n.ports).split(",").map(s => s.trim()).filter(Boolean).length;
  return 0;
}

function buildTopologyData(clientInfo, nodes = []) {
  const mapNodes = [
    {
      id: "client",
      name: "📍 当前访问客户端",
      subName: `${clientInfo.city} (${clientInfo.ip})`,
      lat: clientInfo.lat,
      lon: clientInfo.lon,
      color: "#38bdf8",
      glow: "#38bdf8",
      type: "client",
      estOffset: 0,
      specs: [
        ["接入类型", "边缘访问发起端"],
        ["来源 IP", clientInfo.ip],
        ["接入归属", `${clientInfo.city} (${clientInfo.country})`],
        ["状态", "🟢 已授权安全加密"]
      ],
      ping: 0,
      pingStr: "本机"
    }
  ];
  const mapLinks = [];
  const serverMap = new Map();
  const titleMap = new Map();
  const serverChainModes = new Map();
  const pairLinkCounts = new Map();

  for (const n of nodes) {
    if (n.detour || n.pool) continue;
    const geo = inferGeoFromTitle(n.title);
    const id = String(n.id || n.title);
    const portCount = countNodePorts(n);
    const protoDesc = n.type === "hysteria2"
      ? `Hysteria 2 (${portCount > 1 ? `${portCount}端口跳跃 · ` : ""}${n.port})`
      : `${String(n.type || "vless").toUpperCase()} (${n.port})`;
    const bwDesc = (Number(n.up_mbps) > 0 && Number(n.down_mbps) > 0)
      ? `上行 ${n.up_mbps}M / 下行 ${n.down_mbps}M (Brutal)`
      : "默认速率协商";
    const obj = {
      id,
      name: n.title,
      subName: `${geo.city} · ${n.server}`,
      lat: geo.lat,
      lon: geo.lon,
      color: geo.color,
      glow: geo.glow,
      type: "server",
      estOffset: geo.estOffset,
      specs: [
        ["服务器 IP", String(n.server || "")],
        ["核心协议", protoDesc],
        ["带宽协商", bwDesc],
        ["安全状态", "🟢 实时运行中"],
        ["边缘估算", "⚡ 探测中..."]
      ],
      ping: geo.estOffset + 30,
      pingStr: `~${geo.estOffset + 30} ms`
    };
    mapNodes.push(obj);
    serverMap.set(n.server, obj);
    titleMap.set(n.title, obj);
    mapLinks.push({
      from: "client",
      to: id,
      color: geo.color,
      speed: geo.estOffset < 60 ? 0.0008 : 0.00045,
      curvature: geo.estOffset < 60 ? 0.28 : 0.38,
      label: n.title
    });
  }

  for (const n of nodes) {
    if (!n.detour && !n.pool) continue;
    const entryTitle = n.detour || n.relay_entry_title;
    const entryNode = titleMap.get(entryTitle);
    const isWarp = /warp/i.test(String(n.title || "") + " " + String(n.id || ""));
    let targetNode = (!n.pool && n.server) ? serverMap.get(n.server) : null;
    if (!targetNode) {
      const geo = inferGeoFromTitle(n.title);
      const isSameAsEntry = entryNode && Math.abs(geo.lat - entryNode.lat) < 1 && Math.abs(geo.lon - entryNode.lon) < 1;
      const plotLat = isSameAsEntry ? geo.lat - 1.5 : geo.lat;
      const plotLon = isSameAsEntry ? geo.lon - 2.2 : geo.lon;
      targetNode = {
        id: String(n.id || n.title),
        name: n.title,
        subName: n.pool ? `${geo.city} · 服务端转发 (${entryTitle || "中转"})` : `${geo.city} · ${n.server}`,
        lat: plotLat,
        lon: plotLon,
        color: isWarp ? "#c084fc" : (n.pool ? "#22d3ee" : "#f59e0b"),
        glow: isWarp ? "#d8b4fe" : (n.pool ? "#67e8f9" : "#fbbf24"),
        type: "server",
        estOffset: geo.estOffset,
        specs: [
          ["入口节点", String(n.server || "")],
          ["核心协议", n.pool ? `服务端转发 (${entryTitle || "入口"} -> ${geo.city})` : `链式中转 (${n.detour} -> ${n.port})`],
          ["边缘估算", "⚡ 探测中..."]
        ],
        ping: geo.estOffset + 30,
        pingStr: `~${geo.estOffset + 30} ms`
      };
      mapNodes.push(targetNode);
      if (!n.pool) serverMap.set(n.server, targetNode);
    } else {
      if (!serverChainModes.has(n.server)) {
        serverChainModes.set(n.server, { baseProto: targetNode.specs[1][1], modes: new Set() });
      }
      const meta = serverChainModes.get(n.server);
      meta.modes.add(isWarp ? `Zero Trust WARP (${n.port})` : (n.type === "hysteria2" ? `Hy2 UDP热备 (${n.port})` : `原生落地 (${n.port})`));
      targetNode.specs[1] = ["核心协议", `${meta.baseProto} + 链式: ${[...meta.modes].join(" / ")}`];
    }
    if (entryNode && targetNode) {
      const pairKey = `${entryNode.id}->${targetNode.id}`;
      const idx = pairLinkCounts.get(pairKey) || 0;
      pairLinkCounts.set(pairKey, idx + 1);
      const linkColor = isWarp ? "#c084fc" : ((n.type === "hysteria2" || n.pool) ? "#22d3ee" : "#f59e0b");
      mapLinks.push({
        from: entryNode.id,
        to: targetNode.id,
        color: linkColor,
        speed: isWarp ? 0.00048 : (n.pool ? 0.00056 : (n.type === "hysteria2" ? 0.00054 : 0.00058)),
        curvature: idx === 0 ? -0.26 : -0.44 - (idx - 1) * 0.14,
        label: n.title
      });
    }
  }
  return { mapNodes, mapLinks };
}

function renderPoolQuotaSectionHtml(poolStats = {}) {
  const pools = Object.values(poolStats || {});
  if (pools.length === 0) return "";
  const cards = pools.map(p => {
    const pct = Math.max(0, Math.min(100, Number(p.pct || 0)));
    const barColor = pct >= 90 ? "#ef4444" : (pct >= 70 ? "#f59e0b" : "#10b981");
    const isOver = Number(p.usedBytes || 0) > Number(p.quotaBytes || 0);
    const remainText = isOver
      ? `已超额 +${escapeHtml(formatTrafficBytes(Number(p.usedBytes) - Number(p.quotaBytes)))}`
      : `剩余 ${escapeHtml(formatTrafficBytes(p.remainBytes))}`;
    return `
      <div class="sub-box" style="margin-bottom:1.25rem;padding:1rem 1.25rem;">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;margin-bottom:0.55rem;">
          <div style="display:flex;align-items:center;gap:0.5rem;">
            <strong style="font-size:0.96rem;color:#f8fafc;">🌐 ${escapeHtml(p.label)}共享流量池</strong>
            <span class="sub-tag tag-plat">每月 ${escapeHtml(p.resetDay)} 号重置 (CST)</span>
          </div>
          <div style="font-size:0.88rem;font-weight:700;color:${isOver ? '#f87171' : '#34d399'};">
            ${remainText} <span style="color:#94a3b8;font-weight:500;">/ ${escapeHtml(p.quotaGb)} GB</span>
          </div>
        </div>
        <div style="width:100%;height:8px;background:#0f172a;border-radius:999px;overflow:hidden;border:1px solid #334155;">
          <div style="width:${pct.toFixed(1)}%;height:100%;background:${barColor};transition:width 0.3s;"></div>
        </div>
        <div style="display:flex;justify-content:space-between;align-items:center;margin-top:0.45rem;font-size:0.78rem;color:#94a3b8;">
          <span>本月已用 ${escapeHtml(formatTrafficBytes(p.usedBytes))} (${Number(p.pct || 0).toFixed(1)}%) · 全站账号共用</span>
          <span>${p.updatedAt ? `更新: ${escapeHtml(new Date(p.updatedAt).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai" }))}` : "尚无消耗记录"}</span>
        </div>
      </div>`;
  }).join("");
  return cards;
}

function renderHtml(token, origin, request, runtimeCfg, poolStats = {}) {
  const { whitelistMap, accountsMap } = runtimeCfg;
  const identity = whitelistMap[token] || "专属授权";
  const isAdminUser = isAdminIdentity(identity);
  const nodes = resolveNodesForToken(runtimeCfg.nodes, token, accountsMap, isAdminUser);
  const encToken = encodeURIComponent(token);
  const rawSubUrl = `${origin}/sub.txt?token=${encToken}`;
  const shadowrocketUrl = `${origin}/shadowrocket.yaml?token=${encToken}`;
  const singboxUrl = `${origin}/sing-box.json?token=${encToken}`;
  const singboxGlobalUrl = `${origin}/sing-box-global.json?token=${encToken}`;
  const clashUrl = `${origin}/clash.yaml?token=${encToken}`;
  const singboxDeepLink = `sing-box://import-remote-profile?url=${encodeURIComponent(singboxUrl)}#${encodeURIComponent("私有极速网关")}`;
  const singboxGlobalDeepLink = `sing-box://import-remote-profile?url=${encodeURIComponent(singboxGlobalUrl)}#${encodeURIComponent("私有网关·全局接管")}`;
  const clashDeepLink = `clash://install-config?url=${encodeURIComponent(clashUrl)}&name=${encodeURIComponent("私有极速网关")}`;
  const shadowrocketDeepLink = `shadowrocket://add/sub://${toUrlSafeBase64(shadowrocketUrl)}?remark=${encodeURIComponent("私有极速网关")}`;

  let cards = "";
  for (let i = 0; i < nodes.length; i++) {
    const n = nodes[i];
    const link = formatSingleNodeLink(n);
    const portCount = countNodePorts(n);
    const isWarp = /warp/i.test(String(n.title || "") + " " + String(n.id || ""));
    const badgeText = n.type.toUpperCase() + (
      n.pool
        ? ` (${portCount}端口跳跃 · 服务端落地)`
        : (portCount > 1
          ? ` (${portCount}端口跳跃 · Brutal)`
          : (n.detour ? (isWarp ? " (海外中转 · Zero Trust WARP)" : (n.type === "hysteria2" ? " (海外链式 · Hy2 UDP热备)" : " (海外链式中转)")) : " (Reality)"))
    );
    const actionHtml = link
      ? `<button class="btn btn-outline" data-copy="${escapeHtml(link)}" onclick="copyText(this.dataset.copy, this)">复制单节点链接</button>`
      : `<span style="color:#94a3b8;font-size:0.8rem;">💡 跨国链式中转：请使用上方 Sing-box、Clash 或 Shadowrocket 订阅自动加载（前置：${escapeHtml(n.detour)}）</span>`;
    cards += `
      <div class="card">
        <div class="card-header">
          <span class="badge badge-sub">${escapeHtml(n.title)}</span>
          <span class="badge" style="background:#e0f2fe;color:#0369a1;">${escapeHtml(badgeText)}</span>
        </div>
        <div class="card-body">
          <div class="field">
            <span class="label">服务器节点:</span>
            <span class="val">${escapeHtml(n.server)}:${escapeHtml(n.ports || n.port)}</span>
          </div>
          <div class="field">
            <span class="label">伪装域名 / SNI:</span>
            <span class="val">${escapeHtml(n.sni)}</span>
          </div>
          <div class="actions">
            ${actionHtml}
          </div>
        </div>
      </div>
    `;
  }

  const clientIp = request?.headers?.get("cf-connecting-ip") || "127.0.0.1";
  const clientCountry = request?.headers?.get("cf-ipcountry") || "CN";
  const clientCity = request?.cf?.city || request?.headers?.get("cf-ipcity") || "中国";
  const clientLat = Number(request?.cf?.latitude) || 31.23;
  const clientLon = Number(request?.cf?.longitude) || 121.47;
  const clientInfoObj = {
    ip: clientIp,
    country: clientCountry,
    city: clientCity,
    lat: clientLat,
    lon: clientLon
  };
  const topoPayload = buildTopologyData(clientInfoObj, nodes);
  const safeJson = (v) => JSON.stringify(v).replace(/</g, "\\u003c").replace(/>/g, "\\u003e");
  const primaryNodeTags = nodes.filter(n => !n?.group).map(n => n.title);
  const defaultGlobalTag = primaryNodeTags.find(t => /warp/i.test(String(t || ""))) || primaryNodeTags[0] || "direct";
  const poolQuotaSectionHtml = renderPoolQuotaSectionHtml(poolStats);
  const singboxGlobalItemHtml = isAdminUser ? `
      <div class="sub-item">
        <div class="sub-info">
          <div class="sub-title-row">
            <h3>Sing-box 全局接管</h3>
            <span class="sub-tag tag-admin">仅管理员</span>
            <span class="sub-tag tag-plat">无分流 · 零 CN 泄露</span>
          </div>
          <p>默认选中 ${escapeHtml(defaultGlobalTag)} · 仅保留私网与控制面直连 · 适合敏感场景与免规则集应急</p>
        </div>
        <div class="sub-actions">
          <a class="btn" href="${escapeHtml(singboxGlobalDeepLink)}">一键导入</a>
          <button class="btn btn-ghost" data-copy="${escapeHtml(singboxGlobalUrl)}" onclick="copyText(this.dataset.copy, this)">复制</button>
          <button class="btn btn-ghost" data-qr-title="Sing-box 全局接管" data-qr-url="${escapeHtml(singboxGlobalUrl)}" data-qr-deep="${escapeHtml(singboxGlobalDeepLink)}" onclick="openQrModal(this)">扫码</button>
        </div>
      </div>` : "";
  const legendItemsHtml = topoPayload.mapLinks.map(lk =>
    `<span class="leg-item"><span class="leg-line" style="background:${escapeHtml(lk.color)};box-shadow:0 0 8px ${escapeHtml(lk.color)};"></span> ${escapeHtml(lk.label)}</span>`
  ).join("");

  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>私有专属代理网关控制台</title>
  <style>
    :root {
      --bg: #0f172a;
      --card-bg: #1e293b;
      --border: #334155;
      --text: #f8fafc;
      --text-muted: #94a3b8;
      --primary: #38bdf8;
      --primary-hover: #0ea5e9;
      --radius: 12px;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    body { background-color: var(--bg); color: var(--text); padding: 2rem 1rem; min-height: 100vh; display: flex; justify-content: center; }
    .container { max-width: 820px; width: 100%; }
    .header { text-align: center; margin-bottom: 2rem; }
    .header h1 { font-size: 1.8rem; font-weight: 700; color: #fff; margin-bottom: 0.5rem; }
    .header p { color: var(--text-muted); font-size: 0.95rem; }
    .user-pill { display: inline-flex; align-items: center; gap: 0.5rem; background: #064e3b; color: #6ee7b7; padding: 0.25rem 0.75rem; border-radius: 999px; font-size: 0.85rem; font-weight: 600; margin-top: 0.5rem; }
    .section-title { font-size: 1.2rem; font-weight: 600; margin: 1.5rem 0 1rem; color: #e2e8f0; display: flex; align-items: center; gap: 0.5rem; }
    .sub-box { background: var(--card-bg); border: 1px solid var(--border); border-radius: var(--radius); padding: 1.25rem; margin-bottom: 1.5rem; }
    .sub-item { display: flex; align-items: center; justify-content: space-between; gap: 1rem; padding: 0.9rem 0; border-bottom: 1px solid var(--border); }
    .sub-item:last-child { border-bottom: none; padding-bottom: 0; }
    .sub-item:first-child { padding-top: 0; }
    .sub-info { flex: 1; min-width: 0; }
    .sub-title-row { display: flex; align-items: center; flex-wrap: wrap; gap: 0.45rem; margin-bottom: 0.25rem; }
    .sub-info h3 { font-size: 1rem; font-weight: 600; color: #f8fafc; }
    .sub-info p { font-size: 0.84rem; color: var(--text-muted); line-height: 1.45; }
    .sub-tag { display: inline-flex; align-items: center; padding: 0.12rem 0.48rem; border-radius: 999px; font-size: 0.72rem; font-weight: 600; white-space: nowrap; }
    .tag-rec { background: rgba(16, 185, 129, 0.16); color: #34d399; border: 1px solid rgba(52, 211, 153, 0.35); }
    .tag-admin { background: rgba(245, 158, 11, 0.16); color: #fbbf24; border: 1px solid rgba(251, 191, 36, 0.35); }
    .tag-plat { background: rgba(148, 163, 184, 0.12); color: #cbd5e1; border: 1px solid rgba(148, 163, 184, 0.25); }
    .sub-actions { display: flex; align-items: center; gap: 0.45rem; flex-shrink: 0; }
    .btn { background: var(--primary); color: #0f172a; border: 1px solid transparent; padding: 0.48rem 0.9rem; border-radius: 6px; font-size: 0.84rem; font-weight: 600; cursor: pointer; transition: all 0.2s; flex-shrink: 0; white-space: nowrap; text-decoration: none; display: inline-flex; align-items: center; justify-content: center; gap: 0.3rem; }
    .btn:hover { background: var(--primary-hover); }
    .btn-ghost { background: rgba(15, 23, 42, 0.55); color: #cbd5e1; border: 1px solid var(--border); }
    .btn-ghost:hover { background: rgba(56, 189, 248, 0.12); color: #fff; border-color: var(--primary); }
    .btn-outline { background: transparent; color: var(--primary); border: 1px solid var(--primary); }
    .btn-outline:hover { background: rgba(56, 189, 248, 0.1); }
    .qr-modal { position: fixed; inset: 0; background: rgba(2, 6, 23, 0.78); backdrop-filter: blur(6px); -webkit-backdrop-filter: blur(6px); display: none; align-items: center; justify-content: center; padding: 1rem; z-index: 200; }
    .qr-modal.open { display: flex; }
    .qr-dialog { background: var(--card-bg); border: 1px solid var(--border); border-radius: 14px; padding: 1.25rem; max-width: 340px; width: 100%; text-align: center; box-shadow: 0 20px 45px rgba(0,0,0,0.65); }
    .qr-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.85rem; }
    .qr-head h4 { font-size: 1rem; font-weight: 700; color: #f8fafc; }
    .qr-close { background: transparent; border: none; color: #94a3b8; font-size: 1.25rem; line-height: 1; cursor: pointer; padding: 0.2rem 0.4rem; }
    .qr-close:hover { color: #fff; }
    .qr-tabs { display: flex; gap: 0.4rem; justify-content: center; margin-bottom: 0.85rem; }
    .qr-tab { flex: 1; padding: 0.35rem 0.6rem; border-radius: 6px; border: 1px solid var(--border); background: #0f172a; color: #94a3b8; font-size: 0.78rem; font-weight: 600; cursor: pointer; }
    .qr-tab.active { background: rgba(56, 189, 248, 0.16); color: #38bdf8; border-color: #38bdf8; }
    .qr-canvas-box { display: inline-block; background: #ffffff; padding: 10px; border-radius: 10px; }
    #qrCanvas { display: block; width: 220px; height: 220px; image-rendering: pixelated; }
    .qr-hint { font-size: 0.75rem; color: #94a3b8; margin-top: 0.75rem; line-height: 1.45; }
    @media (max-width: 640px) {
      body { padding: 1.25rem 0.75rem; }
      .sub-item { flex-direction: column; align-items: stretch; gap: 0.7rem; }
      .sub-actions { width: 100%; }
      .sub-actions .btn { flex: 1; }
    }
    .cards-grid { display: grid; grid-template-columns: 1fr; gap: 1rem; }
    .card { background: var(--card-bg); border: 1px solid var(--border); border-radius: var(--radius); padding: 1.25rem; }
    .card-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.75rem; }
    .badge { padding: 0.25rem 0.5rem; border-radius: 4px; font-size: 0.75rem; font-weight: 600; }
    .badge-sub { background: #064e3b; color: #6ee7b7; }
    .field { display: flex; font-size: 0.875rem; margin-bottom: 0.4rem; }
    .field .label { color: var(--text-muted); width: 130px; flex-shrink: 0; }
    .field .val { color: #f1f5f9; word-break: break-all; }
    .actions { margin-top: 1rem; display: flex; gap: 0.5rem; }
    .toast { position: fixed; bottom: 2rem; left: 50%; transform: translateX(-50%); background: #10b981; color: white; padding: 0.5rem 1.5rem; border-radius: 20px; font-size: 0.875rem; opacity: 0; transition: opacity 0.3s; pointer-events: none; z-index: 100; }
    .toast.show { opacity: 1; }

    /* --- 赛博动态网络态势地图卡片样式 --- */
    .topo-card {
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 1.25rem;
      margin-bottom: 1.5rem;
      box-shadow: 0 10px 25px rgba(0,0,0,0.4);
    }
    .topo-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 0.5rem;
      margin-bottom: 0.85rem;
    }
    .topo-title {
      font-size: 1rem;
      font-weight: 700;
      color: #e2e8f0;
      display: flex;
      align-items: center;
      gap: 0.5rem;
    }
    .topo-tags {
      display: flex;
      align-items: center;
      gap: 0.5rem;
      flex-wrap: wrap;
    }
    .topo-badge {
      display: inline-flex;
      align-items: center;
      gap: 0.35rem;
      padding: 0.2rem 0.6rem;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 600;
      background: #0f172a;
      border: 1px solid var(--border);
      color: var(--text-muted);
    }
    .topo-badge.live {
      color: #34d399;
      border-color: rgba(52, 211, 153, 0.3);
      background: rgba(6, 78, 59, 0.4);
    }
    .pulse-dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: #34d399;
      box-shadow: 0 0 8px #34d399;
      animation: livePulse 1.5s infinite;
    }
    @keyframes livePulse {
      0% { transform: scale(0.9); opacity: 0.7; }
      50% { transform: scale(1.3); opacity: 1; }
      100% { transform: scale(0.9); opacity: 0.7; }
    }
    .topo-canvas-wrapper {
      position: relative;
      width: 100%;
      height: 310px;
      background: radial-gradient(circle at 50% 50%, #172554 0%, #0b1120 100%);
      border-radius: 8px;
      overflow: hidden;
      border: 1px solid rgba(51, 65, 85, 0.8);
      touch-action: none;
    }
    #topoCanvas {
      width: 100%;
      height: 100%;
      display: block;
      cursor: crosshair;
    }
    .topo-tooltip {
      position: absolute;
      pointer-events: none;
      opacity: 0;
      transition: opacity 0.2s cubic-bezier(0.4, 0, 0.2, 1), transform 0.2s cubic-bezier(0.4, 0, 0.2, 1);
      background: rgba(15, 23, 42, 0.95);
      backdrop-filter: blur(10px);
      -webkit-backdrop-filter: blur(10px);
      border: 1px solid #38bdf8;
      box-shadow: 0 10px 25px rgba(0,0,0,0.7), 0 0 20px rgba(56, 189, 248, 0.3);
      border-radius: 8px;
      padding: 0.7rem 0.9rem;
      font-size: 0.8rem;
      color: #f8fafc;
      z-index: 20;
      transform: translate(-50%, -115%);
      white-space: nowrap;
    }
    .topo-tooltip.show {
      opacity: 1;
      transform: translate(-50%, -125%);
    }
    .tt-head {
      font-weight: 700;
      color: #38bdf8;
      margin-bottom: 0.35rem;
      font-size: 0.85rem;
      display: flex;
      align-items: center;
      gap: 0.4rem;
      border-bottom: 1px solid rgba(51, 65, 85, 0.6);
      padding-bottom: 0.3rem;
    }
    .tt-row { color: #94a3b8; font-size: 0.75rem; margin-top: 0.25rem; }
    .tt-row span { color: #f1f5f9; font-weight: 600; }
    .topo-legend {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 0.75rem;
      margin-top: 0.85rem;
      padding-top: 0.75rem;
      border-top: 1px solid rgba(51, 65, 85, 0.5);
      font-size: 0.75rem;
      color: var(--text-muted);
    }
    .leg-item { display: inline-flex; align-items: center; gap: 0.4rem; }
    .leg-line { width: 18px; height: 3px; border-radius: 2px; }
    .leg-line.client { background: #38bdf8; box-shadow: 0 0 8px #38bdf8; }
    .leg-line.hy2 { background: #10b981; box-shadow: 0 0 8px #10b981; }
    .leg-line.chain { background: #f59e0b; box-shadow: 0 0 8px #f59e0b; }
    .leg-line.us { background: #818cf8; box-shadow: 0 0 8px #818cf8; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>🛡️ 私有白名单代理网关控制台</h1>
      <p>Hysteria2 多端口离散跳跃 Brutal 抗丢包 · 海外跨国链式中转 · 国内外自动分流</p>
      <div class="user-pill">授权身份: ${escapeHtml(identity)}</div>
    </div>

    <div class="section-title">📦 一键订阅导入 (全客户端适配)</div>
    <div class="sub-box">
      <div class="sub-item">
        <div class="sub-info">
          <div class="sub-title-row">
            <h3>Sing-box 官方配置</h3>
            <span class="sub-tag tag-rec">推荐主力</span>
            <span class="sub-tag tag-plat">Win · macOS · Android · iOS</span>
          </div>
          <p>日常国内外自动分流 · Google 防漏网 · 现代 FakeIP · 10 端口跳跃抗丢包</p>
        </div>
        <div class="sub-actions">
          <a class="btn" href="${escapeHtml(singboxDeepLink)}">一键导入</a>
          <button class="btn btn-ghost" data-copy="${escapeHtml(singboxUrl)}" onclick="copyText(this.dataset.copy, this)">复制</button>
          <button class="btn btn-ghost" data-qr-title="Sing-box 官方配置" data-qr-url="${escapeHtml(singboxUrl)}" data-qr-deep="${escapeHtml(singboxDeepLink)}" onclick="openQrModal(this)">扫码</button>
        </div>
      </div>${singboxGlobalItemHtml}
      <div class="sub-item">
        <div class="sub-info">
          <div class="sub-title-row">
            <h3>Clash / Mihomo 配置</h3>
            <span class="sub-tag tag-plat">Clash Verge · FlClash</span>
          </div>
          <p>规则分流 · 零泄露 DNS · 含跨国链式中转 · 443/UDP 防卡顿</p>
        </div>
        <div class="sub-actions">
          <a class="btn" href="${escapeHtml(clashDeepLink)}">一键导入</a>
          <button class="btn btn-ghost" data-copy="${escapeHtml(clashUrl)}" onclick="copyText(this.dataset.copy, this)">复制</button>
          <button class="btn btn-ghost" data-qr-title="Clash / Mihomo 配置" data-qr-url="${escapeHtml(clashUrl)}" data-qr-deep="${escapeHtml(clashDeepLink)}" onclick="openQrModal(this)">扫码</button>
        </div>
      </div>
      <div class="sub-item">
        <div class="sub-info">
          <div class="sub-title-row">
            <h3>Shadowrocket 专属订阅</h3>
            <span class="sub-tag tag-plat">iOS 小火箭</span>
          </div>
          <p>原生节点源 · 含 10 端口跳跃与链式中转 · 不覆盖本地分流规则</p>
        </div>
        <div class="sub-actions">
          <a class="btn" href="${escapeHtml(shadowrocketDeepLink)}">一键导入</a>
          <button class="btn btn-ghost" data-copy="${escapeHtml(shadowrocketUrl)}" onclick="copyText(this.dataset.copy, this)">复制</button>
          <button class="btn btn-ghost" data-qr-title="Shadowrocket 专属订阅" data-qr-url="${escapeHtml(shadowrocketUrl)}" data-qr-deep="${escapeHtml(shadowrocketDeepLink)}" onclick="openQrModal(this)">扫码</button>
        </div>
      </div>
      <div class="sub-item">
        <div class="sub-info">
          <div class="sub-title-row">
            <h3>Base64 通用直连源</h3>
            <span class="sub-tag tag-plat">v2rayN · NekoBox</span>
          </div>
          <p>标准 Base64 节点源 · 仅下发 100% 直连可达的 Hysteria2 节点</p>
        </div>
        <div class="sub-actions">
          <button class="btn" data-copy="${escapeHtml(rawSubUrl)}" onclick="copyText(this.dataset.copy, this)">复制链接</button>
          <button class="btn btn-ghost" data-qr-title="Base64 通用直连源" data-qr-url="${escapeHtml(rawSubUrl)}" data-qr-deep="" onclick="openQrModal(this)">扫码</button>
        </div>
      </div>
    </div>

    <!-- 赛博风格全球网络拓扑动态大屏 -->
    ${poolQuotaSectionHtml}
    <div class="section-title">⚡ 节点拓扑状态</div>
    <div class="topo-card">
      <div class="topo-header">
        <div class="topo-title">🌐 全球低延迟互联拓扑 · 实时链路态势</div>
        <div class="topo-tags">
          <span class="topo-badge live"><span class="pulse-dot"></span> 实时态势感知</span>
          <span class="topo-badge" id="clientLocBadge">📍 探测中: ${escapeHtml(clientCity)} (${escapeHtml(clientIp)})</span>
        </div>
      </div>

      <div class="topo-canvas-wrapper" id="topoWrapper">
        <canvas id="topoCanvas"></canvas>
        <div id="topoTooltip" class="topo-tooltip"></div>
      </div>

      <div class="topo-legend">
        <span class="leg-item"><span class="leg-line client"></span> 📍 当前客户端</span>
        ${legendItemsHtml}
      </div>
    </div>

    <div class="cards-grid">
      ${cards}
    </div>
  </div>

  <div id="qrModal" class="qr-modal" onclick="if (event.target === this) closeQrModal();">
    <div class="qr-dialog">
      <div class="qr-head">
        <h4 id="qrModalTitle">扫码导入订阅</h4>
        <button class="qr-close" type="button" aria-label="关闭" onclick="closeQrModal()">×</button>
      </div>
      <div id="qrTabs" class="qr-tabs">
        <button id="qrTabDeep" class="qr-tab active" type="button" onclick="switchQrMode('deep')">一键导入码</button>
        <button id="qrTabUrl" class="qr-tab" type="button" onclick="switchQrMode('url')">原始订阅链接</button>
      </div>
      <div class="qr-canvas-box">
        <canvas id="qrCanvas" width="220" height="220"></canvas>
      </div>
      <p id="qrHint" class="qr-hint">本机浏览器离线绘制 · 零第三方泄露</p>
    </div>
  </div>

  <div id="toast" class="toast">已成功复制到剪贴板</div>

  <script>
    if (window.location.search) {
      history.replaceState(null, "", window.location.pathname);
    }
    var toastTimer = null;
    function showToastMsg(msg, isErr) {
      var t = document.getElementById('toast');
      if (!t) return;
      t.textContent = msg;
      t.style.background = isErr ? '#ef4444' : '#10b981';
      t.classList.add('show');
      clearTimeout(toastTimer);
      toastTimer = setTimeout(function() { t.classList.remove('show'); }, 2000);
    }
    function copyText(text, btn) {
      function onOk() {
        showToastMsg('已成功复制到剪贴板', false);
        if (btn) {
          if (!btn.dataset.origText) btn.dataset.origText = btn.innerText;
          clearTimeout(btn._copyTimer);
          btn.innerText = '已复制!';
          btn._copyTimer = setTimeout(function() {
            btn.innerText = btn.dataset.origText;
          }, 2000);
        }
      }
      function fallbackCopy() {
        try {
          var ta = document.createElement('textarea');
          ta.value = text;
          ta.setAttribute('readonly', '');
          ta.style.position = 'fixed';
          ta.style.opacity = '0';
          document.body.appendChild(ta);
          ta.select();
          var ok = document.execCommand('copy');
          document.body.removeChild(ta);
          if (ok) onOk();
          else showToastMsg('复制失败，请长按手动复制', true);
        } catch (err) {
          showToastMsg('复制失败，请手动复制', true);
        }
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(onOk).catch(fallbackCopy);
      } else {
        fallbackCopy();
      }
    }

    // --- 纯前端 ISO/IEC 18004 Byte 模式 QR 码生成器 (Version 1~12, EC-M, 零外部依赖) ---
    function generateQrMatrix(text) {
      var bytes = new TextEncoder().encode(String(text || ''));
      var RS_BLOCKS_M = [
        null,
        [[26,16]],
        [[44,28]],
        [[70,44]],
        [[50,32],[50,32]],
        [[67,43],[67,43]],
        [[43,27],[43,27],[43,27],[43,27]],
        [[49,31],[49,31],[49,31],[49,31]],
        [[60,38],[60,38],[61,39],[61,39]],
        [[58,36],[58,36],[58,36],[59,37],[59,37]],
        [[69,43],[69,43],[69,43],[69,43],[70,44]],
        [[80,50],[81,51],[81,51],[81,51],[81,51]],
        [[58,36],[58,36],[58,36],[58,36],[58,36],[58,36],[59,37],[59,37]]
      ];
      var ALIGN_POS = [
        null, [], [6,18], [6,22], [6,26], [6,30], [6,34],
        [6,22,38], [6,24,42], [6,26,46], [6,28,50], [6,30,54], [6,32,58]
      ];
      var version = 0, dataCap = 0;
      for (var v = 1; v <= 12; v++) {
        var totalData = 0;
        for (var bi = 0; bi < RS_BLOCKS_M[v].length; bi++) totalData += RS_BLOCKS_M[v][bi][1];
        var hdrBits = 4 + (v <= 9 ? 8 : 16);
        if (hdrBits + bytes.length * 8 <= totalData * 8) {
          version = v;
          dataCap = totalData;
          break;
        }
      }
      if (!version) throw new Error('QR payload too long: ' + bytes.length);

      var bits = [];
      function pushBits(val, len) {
        for (var i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
      }
      pushBits(4, 4);
      pushBits(bytes.length, version <= 9 ? 8 : 16);
      for (var i = 0; i < bytes.length; i++) pushBits(bytes[i], 8);
      var maxBits = dataCap * 8;
      var term = Math.min(4, maxBits - bits.length);
      pushBits(0, term);
      while (bits.length % 8 !== 0) bits.push(0);
      var padIdx = 0;
      while (bits.length < maxBits) {
        pushBits(padIdx % 2 === 0 ? 0xEC : 0x11, 8);
        padIdx++;
      }

      var dataBytes = new Array(dataCap);
      for (var i = 0; i < dataCap; i++) {
        var b = 0;
        for (var k = 0; k < 8; k++) b = (b << 1) | bits[i * 8 + k];
        dataBytes[i] = b;
      }

      var GF_EXP = new Array(256), GF_LOG = new Array(256);
      var x = 1;
      for (var i = 0; i < 256; i++) {
        GF_EXP[i] = x;
        GF_LOG[x] = i;
        x <<= 1;
        if (x & 0x100) x ^= 0x11D;
      }
      GF_LOG[0] = 0;
      function gfMul(a, b) {
        return (a === 0 || b === 0) ? 0 : GF_EXP[(GF_LOG[a] + GF_LOG[b]) % 255];
      }
      function rsGenPoly(deg) {
        var poly = [1];
        for (var i = 0; i < deg; i++) {
          var next = new Array(poly.length + 1).fill(0);
          var root = GF_EXP[i];
          for (var j = 0; j < poly.length; j++) {
            next[j] ^= poly[j];
            next[j + 1] ^= gfMul(poly[j], root);
          }
          poly = next;
        }
        return poly;
      }
      function rsEncode(data, ecCount) {
        var gen = rsGenPoly(ecCount);
        var res = data.slice().concat(new Array(ecCount).fill(0));
        for (var i = 0; i < data.length; i++) {
          var coef = res[i];
          if (coef !== 0) {
            for (var j = 0; j < gen.length; j++) {
              res[i + j] ^= gfMul(gen[j], coef);
            }
          }
        }
        return res.slice(data.length);
      }

      var blocksSpec = RS_BLOCKS_M[version];
      var dcBlocks = [], ecBlocks = [];
      var offset = 0, maxDc = 0, maxEc = 0;
      for (var i = 0; i < blocksSpec.length; i++) {
        var tot = blocksSpec[i][0], dc = blocksSpec[i][1], ec = tot - dc;
        var chunk = dataBytes.slice(offset, offset + dc);
        offset += dc;
        dcBlocks.push(chunk);
        ecBlocks.push(rsEncode(chunk, ec));
        if (dc > maxDc) maxDc = dc;
        if (ec > maxEc) maxEc = ec;
      }
      var codewords = [];
      for (var i = 0; i < maxDc; i++) {
        for (var j = 0; j < dcBlocks.length; j++) {
          if (i < dcBlocks[j].length) codewords.push(dcBlocks[j][i]);
        }
      }
      for (var i = 0; i < maxEc; i++) {
        for (var j = 0; j < ecBlocks.length; j++) {
          if (i < ecBlocks[j].length) codewords.push(ecBlocks[j][i]);
        }
      }

      var size = version * 4 + 17;
      function bchDigit(d) {
        var digit = 0;
        while (d !== 0) { digit++; d >>>= 1; }
        return digit;
      }
      function bchFormat(mask) {
        var d = (0 << 3) | mask;
        var v = d << 10;
        var G15 = (1<<10)|(1<<8)|(1<<5)|(1<<4)|(1<<2)|(1<<1)|1;
        while (bchDigit(v) - bchDigit(G15) >= 0) v ^= (G15 << (bchDigit(v) - bchDigit(G15)));
        return ((d << 10) | v) ^ 0x5412;
      }
      function bchVersion(ver) {
        var v = ver << 12;
        var G18 = 0x1F25;
        while (bchDigit(v) - bchDigit(G18) >= 0) v ^= (G18 << (bchDigit(v) - bchDigit(G18)));
        return (ver << 12) | v;
      }
      function maskFn(pat, r, c) {
        if (pat === 0) return (r + c) % 2 === 0;
        if (pat === 1) return r % 2 === 0;
        if (pat === 2) return c % 3 === 0;
        if (pat === 3) return (r + c) % 3 === 0;
        if (pat === 4) return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
        if (pat === 5) return ((r * c) % 2 + (r * c) % 3) === 0;
        if (pat === 6) return (((r * c) % 2 + (r * c) % 3) % 2) === 0;
        return (((r * c) % 3 + (r + c) % 2) % 2) === 0;
      }
      function buildWithMask(maskPat, testOnly) {
        var mod = new Array(size);
        for (var r = 0; r < size; r++) mod[r] = new Array(size).fill(null);

        function putFinder(row, col) {
          for (var r = -1; r <= 7; r++) {
            if (row + r < 0 || row + r >= size) continue;
            for (var c = -1; c <= 7; c++) {
              if (col + c < 0 || col + c >= size) continue;
              var dark = (r >= 0 && r <= 6 && (c === 0 || c === 6)) ||
                         (c >= 0 && c <= 6 && (r === 0 || r === 6)) ||
                         (r >= 2 && r <= 4 && c >= 2 && c <= 4);
              mod[row + r][col + c] = dark;
            }
          }
        }
        putFinder(0, 0);
        putFinder(size - 7, 0);
        putFinder(0, size - 7);

        var pos = ALIGN_POS[version];
        for (var i = 0; i < pos.length; i++) {
          for (var j = 0; j < pos.length; j++) {
            var r0 = pos[i], c0 = pos[j];
            if (mod[r0][c0] !== null) continue;
            for (var dr = -2; dr <= 2; dr++) {
              for (var dc = -2; dc <= 2; dc++) {
                mod[r0 + dr][c0 + dc] = (dr === -2 || dr === 2 || dc === -2 || dc === 2 || (dr === 0 && dc === 0));
              }
            }
          }
        }

        for (var r = 8; r < size - 8; r++) {
          if (mod[r][6] === null) mod[r][6] = (r % 2 === 0);
        }
        for (var c = 8; c < size - 8; c++) {
          if (mod[6][c] === null) mod[6][c] = (c % 2 === 0);
        }

        var fmt = bchFormat(maskPat);
        for (var i = 0; i < 15; i++) {
          var bit = (!testOnly && ((fmt >>> i) & 1) === 1);
          if (i < 6) mod[i][8] = bit;
          else if (i < 8) mod[i + 1][8] = bit;
          else mod[size - 15 + i][8] = bit;
          if (i < 8) mod[8][size - i - 1] = bit;
          else if (i < 9) mod[8][15 - i] = bit;
          else mod[8][15 - i - 1] = bit;
        }
        mod[size - 8][8] = !testOnly;

        if (version >= 7) {
          var vbits = bchVersion(version);
          for (var i = 0; i < 18; i++) {
            var vb = (!testOnly && ((vbits >>> i) & 1) === 1);
            var r = Math.floor(i / 3), c = (i % 3) + size - 11;
            mod[r][c] = vb;
            mod[c][r] = vb;
          }
        }

        var inc = -1, row = size - 1, bitIdx = 7, byteIdx = 0;
        for (var col = size - 1; col > 0; col -= 2) {
          if (col === 6) col--;
          while (true) {
            for (var c = 0; c < 2; c++) {
              if (mod[row][col - c] === null) {
                var dark = false;
                if (byteIdx < codewords.length) {
                  dark = (((codewords[byteIdx] >>> bitIdx) & 1) === 1);
                }
                if (maskFn(maskPat, row, col - c)) dark = !dark;
                mod[row][col - c] = dark;
                bitIdx--;
                if (bitIdx === -1) { byteIdx++; bitIdx = 7; }
              }
            }
            row += inc;
            if (row < 0 || row >= size) {
              row -= inc;
              inc = -inc;
              break;
            }
          }
        }
        return mod;
      }
      function lostPoint(mod) {
        var pts = 0;
        for (var r = 0; r < size; r++) {
          for (var c = 0; c < size; c++) {
            var same = 0, dark = mod[r][c];
            for (var dr = -1; dr <= 1; dr++) {
              if (r + dr < 0 || r + dr >= size) continue;
              for (var dc = -1; dc <= 1; dc++) {
                if (c + dc < 0 || c + dc >= size || (dr === 0 && dc === 0)) continue;
                if (dark === mod[r + dr][c + dc]) same++;
              }
            }
            if (same > 5) pts += (3 + same - 5);
          }
        }
        for (var r = 0; r < size - 1; r++) {
          for (var c = 0; c < size - 1; c++) {
            var cnt = (mod[r][c] ? 1 : 0) + (mod[r + 1][c] ? 1 : 0) + (mod[r][c + 1] ? 1 : 0) + (mod[r + 1][c + 1] ? 1 : 0);
            if (cnt === 0 || cnt === 4) pts += 3;
          }
        }
        for (var r = 0; r < size; r++) {
          for (var c = 0; c < size - 6; c++) {
            if (mod[r][c] && !mod[r][c+1] && mod[r][c+2] && mod[r][c+3] && mod[r][c+4] && !mod[r][c+5] && mod[r][c+6]) pts += 40;
          }
        }
        for (var c = 0; c < size; c++) {
          for (var r = 0; r < size - 6; r++) {
            if (mod[r][c] && !mod[r+1][c] && mod[r+2][c] && mod[r+3][c] && mod[r+4][c] && !mod[r+5][c] && mod[r+6][c]) pts += 40;
          }
        }
        var darkCount = 0;
        for (var r = 0; r < size; r++) {
          for (var c = 0; c < size; c++) if (mod[r][c]) darkCount++;
        }
        pts += (Math.abs(100 * darkCount / size / size - 50) / 5) * 10;
        return pts;
      }

      var bestMask = 0, minPts = 1e9;
      for (var p = 0; p < 8; p++) {
        var m = buildWithMask(p, true);
        var pts = lostPoint(m);
        if (pts < minPts) { minPts = pts; bestMask = p; }
      }
      return { version: version, mask: bestMask, size: size, matrix: buildWithMask(bestMask, false) };
    }

    var qrState = { url: '', deep: '', mode: 'deep' };
    function drawQrToCanvas(payload) {
      var canvas = document.getElementById('qrCanvas');
      if (!canvas) return false;
      try {
        var qr = generateQrMatrix(payload);
        var quiet = 4, total = qr.size + quiet * 2;
        var scale = Math.max(3, Math.floor(220 / total));
        var pxSize = total * scale;
        canvas.width = pxSize;
        canvas.height = pxSize;
        var ctx = canvas.getContext('2d');
        ctx.fillStyle = '#ffffff';
        ctx.fillRect(0, 0, pxSize, pxSize);
        ctx.fillStyle = '#0f172a';
        for (var r = 0; r < qr.size; r++) {
          for (var c = 0; c < qr.size; c++) {
            if (qr.matrix[r][c]) {
              ctx.fillRect((c + quiet) * scale, (r + quiet) * scale, scale, scale);
            }
          }
        }
        return true;
      } catch (err) {
        var ctx = canvas.getContext('2d');
        canvas.width = 220;
        canvas.height = 220;
        ctx.fillStyle = '#1e293b';
        ctx.fillRect(0, 0, 220, 220);
        ctx.fillStyle = '#f87171';
        ctx.font = '600 13px -apple-system, sans-serif';
        ctx.textAlign = 'center';
        ctx.fillText('二维码容量超限', 110, 102);
        ctx.fillStyle = '#94a3b8';
        ctx.font = '12px -apple-system, sans-serif';
        ctx.fillText('请关闭弹窗并使用「复制」', 110, 126);
        var hint = document.getElementById('qrHint');
        if (hint) {
          hint.style.color = '#f87171';
          hint.textContent = '链接长度超出离线 QR V12 上限 (287 字节)，请直接使用「复制」按钮导入。';
        }
        showToastMsg('订阅链接过长，无法生成二维码，请改用复制导入', true);
        return false;
      }
    }
    function switchQrMode(mode) {
      qrState.mode = mode;
      var tabDeep = document.getElementById('qrTabDeep');
      var tabUrl = document.getElementById('qrTabUrl');
      var hint = document.getElementById('qrHint');
      if (tabDeep) tabDeep.classList.toggle('active', mode === 'deep');
      if (tabUrl) tabUrl.classList.toggle('active', mode === 'url');
      var payload = (mode === 'deep' && qrState.deep) ? qrState.deep : qrState.url;
      if (hint) {
        hint.style.color = '#94a3b8';
        hint.textContent = (mode === 'deep' && qrState.deep)
          ? '本机浏览器离线绘制 · 使用系统相机或客户端扫一扫直接唤起导入'
          : '本机浏览器离线绘制 · 扫描获取原始 HTTPS 订阅地址（零第三方泄露）';
      }
      drawQrToCanvas(payload);
    }
    function openQrModal(btn) {
      qrState.url = btn.getAttribute('data-qr-url') || '';
      qrState.deep = btn.getAttribute('data-qr-deep') || '';
      var titleEl = document.getElementById('qrModalTitle');
      var tabsEl = document.getElementById('qrTabs');
      if (titleEl) titleEl.textContent = (btn.getAttribute('data-qr-title') || '订阅') + ' · 扫码导入';
      if (tabsEl) tabsEl.style.display = qrState.deep ? 'flex' : 'none';
      switchQrMode(qrState.deep ? 'deep' : 'url');
      var modal = document.getElementById('qrModal');
      if (modal) modal.classList.add('open');
    }
    function closeQrModal() {
      var modal = document.getElementById('qrModal');
      if (modal) modal.classList.remove('open');
    }
    document.addEventListener('keydown', function(e) {
      if (e.key === 'Escape') closeQrModal();
    });

    // --- 动态拓扑地图与交互引擎 ---
    (function initTopologyMap() {
      const canvas = document.getElementById('topoCanvas');
      if (!canvas) return;
      const ctx = canvas.getContext('2d');
      const tooltip = document.getElementById('topoTooltip');
      const wrapper = document.getElementById('topoWrapper');

      function escHtml(v) {
        return String(v ?? '')
          .replace(/&/g, '&amp;')
          .replace(/</g, '&lt;')
          .replace(/>/g, '&gt;')
          .replace(/"/g, '&quot;')
          .replace(/'/g, '&#39;');
      }

      const CLIENT_INFO = ${safeJson(clientInfoObj)};
      const NODES = ${safeJson(topoPayload.mapNodes)};
      const LINKS = ${safeJson(topoPayload.mapLinks)};

      let hoveredNode = null;
      let mouseX = -999, mouseY = -999;
      let width = 0, height = 0;
      let dpr = window.devicePixelRatio || 1;

      function project(lat, lon, w, h) {
        const padX = 40;
        const padY = 30;
        const innerW = w - padX * 2;
        const innerH = h - padY * 2;
        let lonNorm = (lon - 150 + 540) % 360;
        let x = padX + (lonNorm / 360) * innerW;
        let clampedLat = Math.max(-50, Math.min(75, lat));
        let latNorm = (75 - clampedLat) / 125;
        let y = padY + latNorm * innerH;
        return { x: x, y: y };
      }

      function resize() {
        const rect = wrapper.getBoundingClientRect();
        width = rect.width;
        height = rect.height;
        dpr = window.devicePixelRatio || 1;
        canvas.width = width * dpr;
        canvas.height = height * dpr;
        ctx.scale(dpr, dpr);

        NODES.forEach(function(n) {
          const pt = project(n.lat, n.lon, width, height);
          n.x = pt.x;
          n.y = pt.y;
          if (n.radius === undefined) n.radius = 6;
        });
      }
      window.addEventListener('resize', resize);
      resize();

      function onPointerMove(e) {
        const rect = canvas.getBoundingClientRect();
        mouseX = e.clientX - rect.left;
        mouseY = e.clientY - rect.top;

        let found = null;
        for (let i = 0; i < NODES.length; i++) {
          const n = NODES[i];
          const dist = Math.hypot(n.x - mouseX, n.y - mouseY);
          if (dist < 25) {
            found = n;
            break;
          }
        }

        if (found !== hoveredNode) {
          hoveredNode = found;
          if (hoveredNode) {
            canvas.style.cursor = 'pointer';
            let specRows = hoveredNode.specs.map(function(item) {
              return '<div class="tt-row">' + escHtml(item[0]) + ': <span>' + escHtml(item[1]) + '</span></div>';
            }).join('');
            tooltip.innerHTML = '<div class="tt-head">' + escHtml(hoveredNode.name) + '</div>' +
              '<div class="tt-row" style="color:#38bdf8;font-weight:600;">' + escHtml(hoveredNode.subName) + '</div>' +
              specRows;
            tooltip.classList.add('show');
            const ttW = tooltip.offsetWidth || 200;
            const ttH = tooltip.offsetHeight || 110;
            const clampedX = Math.max(ttW / 2 + 8, Math.min(width - ttW / 2 - 8, hoveredNode.x));
            const placeBelow = (hoveredNode.y - ttH - 18) < 8;
            tooltip.style.left = clampedX + 'px';
            tooltip.style.top = (placeBelow ? (hoveredNode.y + 18) : hoveredNode.y) + 'px';
            tooltip.style.transform = placeBelow ? 'translate(-50%, 0)' : 'translate(-50%, -125%)';
          } else {
            canvas.style.cursor = 'crosshair';
            tooltip.classList.remove('show');
            tooltip.style.transform = '';
          }
        }
      }

      function onPointerLeave() {
        hoveredNode = null;
        canvas.style.cursor = 'crosshair';
        tooltip.classList.remove('show');
      }

      canvas.addEventListener('mousemove', onPointerMove);
      canvas.addEventListener('mouseleave', onPointerLeave);
      canvas.addEventListener('touchstart', function(e) {
        if (e.touches.length > 0) {
          onPointerMove(e.touches[0]);
        }
      }, { passive: true });

      const WORLD_SILHOUETTES = [
        [[10, 100], [20, 110], [30, 120], [40, 116], [50, 125], [60, 140], [55, 130], [40, 80], [30, 70], [20, 80], [10, 100]],
        [[31, 131], [35, 136], [38, 141], [43, 144], [40, 140], [34, 133], [31, 131]],
        [[60, -140], [50, -125], [38, -123], [30, -115], [20, -100], [25, -80], [35, -75], [45, -65], [55, -60], [60, -80], [65, -100], [60, -140]],
        [[60, 10], [50, 20], [40, 10], [30, 30], [10, 40], [-10, 40], [-30, 25], [0, 10], [20, 0], [40, -5], [50, 0], [60, 10]],
        [[-15, 130], [-25, 150], [-35, 145], [-35, 115], [-20, 120], [-15, 130]]
      ];

      function drawCyberWorldGrid() {
        ctx.save();
        ctx.strokeStyle = 'rgba(30, 41, 59, 0.45)';
        ctx.lineWidth = 1;
        for (let lon = -180; lon <= 180; lon += 45) {
          const pTop = project(75, lon, width, height);
          const pBot = project(-50, lon, width, height);
          ctx.beginPath();
          ctx.moveTo(pTop.x, 0);
          ctx.lineTo(pBot.x, height);
          ctx.stroke();
        }
        for (let lat = -30; lat <= 60; lat += 30) {
          const p1 = project(lat, 0, width, height);
          ctx.beginPath();
          ctx.moveTo(0, p1.y);
          ctx.lineTo(width, p1.y);
          ctx.stroke();
        }

        ctx.fillStyle = 'rgba(30, 41, 59, 0.55)';
        ctx.strokeStyle = 'rgba(51, 65, 85, 0.5)';
        ctx.lineWidth = 1;
        WORLD_SILHOUETTES.forEach(function(poly) {
          ctx.beginPath();
          poly.forEach(function(coord, idx) {
            const pt = project(coord[0], coord[1], width, height);
            if (idx === 0) ctx.moveTo(pt.x, pt.y);
            else ctx.lineTo(pt.x, pt.y);
          });
          ctx.closePath();
          ctx.fill();
          ctx.stroke();
        });
        ctx.restore();
      }

      function getBezierPoint(p0, p1, p2, t) {
        const inv = 1 - t;
        return {
          x: inv * inv * p0.x + 2 * inv * t * p1.x + t * t * p2.x,
          y: inv * inv * p0.y + 2 * inv * t * p1.y + t * t * p2.y
        };
      }

      function drawAnimatedLinks(now) {
        LINKS.forEach(function(link) {
          const n1 = NODES.find(function(n) { return n.id === link.from; });
          const n2 = NODES.find(function(n) { return n.id === link.to; });
          if (!n1 || !n2) return;

          const midX = (n1.x + n2.x) / 2;
          const midY = (n1.y + n2.y) / 2 - Math.abs(n2.x - n1.x) * link.curvature;
          const ctrl = { x: midX, y: midY };

          ctx.save();
          ctx.beginPath();
          ctx.moveTo(n1.x, n1.y);
          ctx.quadraticCurveTo(ctrl.x, ctrl.y, n2.x, n2.y);
          ctx.strokeStyle = link.color;
          ctx.globalAlpha = 0.25;
          ctx.lineWidth = 1.5;
          ctx.setLineDash([4, 4]);
          ctx.stroke();
          ctx.restore();

          const particleOffsets = [0, 0.5];
          particleOffsets.forEach(function(offset) {
            const progress = (now * link.speed + offset) % 1;
            const pt = getBezierPoint(n1, ctrl, n2, progress);

            ctx.save();
            ctx.beginPath();
            ctx.arc(pt.x, pt.y, 3, 0, Math.PI * 2);
            ctx.fillStyle = link.color;
            ctx.shadowBlur = 12;
            ctx.shadowColor = link.color;
            ctx.globalAlpha = 0.95;
            ctx.fill();

            const tailCount = 6;
            for (let k = 1; k <= tailCount; k++) {
              const tailProg = Math.max(0, progress - k * 0.012);
              const tailPt = getBezierPoint(n1, ctrl, n2, tailProg);
              ctx.beginPath();
              ctx.arc(tailPt.x, tailPt.y, Math.max(1, 2.5 - k * 0.35), 0, Math.PI * 2);
              ctx.fillStyle = link.color;
              ctx.globalAlpha = (1 - k / tailCount) * 0.6;
              ctx.fill();
            }
            ctx.restore();
          });
        });
      }

      function drawNodes(now) {
        NODES.forEach(function(n) {
          const isHovered = (hoveredNode && hoveredNode.id === n.id);
          const targetR = isHovered ? 11 : (n.type === 'client' ? 7 : 6);
          n.radius += (targetR - n.radius) * 0.2;

          ctx.save();
          const pulseSpeed = 2800;
          const pulsePhase = (now % pulseSpeed) / pulseSpeed;
          const maxPulseR = isHovered ? 26 : 18;
          const currentPulseR = n.radius + pulsePhase * (maxPulseR - n.radius);
          const pulseAlpha = (1 - pulsePhase) * (isHovered ? 0.9 : 0.6);

          ctx.beginPath();
          ctx.arc(n.x, n.y, currentPulseR, 0, Math.PI * 2);
          ctx.strokeStyle = n.glow;
          ctx.globalAlpha = pulseAlpha;
          ctx.lineWidth = 1.5;
          ctx.stroke();

          ctx.beginPath();
          ctx.arc(n.x, n.y, n.radius, 0, Math.PI * 2);
          ctx.fillStyle = n.color;
          ctx.shadowBlur = isHovered ? 25 : 12;
          ctx.shadowColor = n.glow;
          ctx.globalAlpha = 1.0;
          ctx.fill();

          ctx.beginPath();
          ctx.arc(n.x, n.y, n.radius * 0.45, 0, Math.PI * 2);
          ctx.fillStyle = '#ffffff';
          ctx.globalAlpha = 0.95;
          ctx.fill();

          ctx.restore();
          ctx.save();
          ctx.font = '600 11px -apple-system, sans-serif';
          ctx.fillStyle = isHovered ? '#ffffff' : '#cbd5e1';
          ctx.textAlign = 'center';
          ctx.shadowBlur = 6;
          ctx.shadowColor = '#000000';

          const labelY = n.y + n.radius + 14;
          const parts = String(n.name || '').split(' ');
          let labelText = n.type === 'client' ? '📍 当前位置' : (parts.length > 1 ? parts[0] + ' ' + parts[1] : n.name);
          if (n.pingStr && n.type !== 'client') {
            labelText += ' (' + n.pingStr + ')';
          }
          ctx.fillText(labelText, n.x, labelY);
          ctx.restore();
        });
      }

      function renderLoop(time) {
        ctx.clearRect(0, 0, width, height);
        drawCyberWorldGrid();
        drawAnimatedLinks(time);
        drawNodes(time);
        requestAnimationFrame(renderLoop);
      }
      requestAnimationFrame(renderLoop);

      async function runClientLatencyProbe() {
        try {
          const t0 = performance.now();
          const resp = await fetch(window.location.origin + '/ping', {
            method: 'HEAD',
            credentials: 'same-origin',
            cache: 'no-store'
          });
          if (!resp.ok) throw new Error('HTTP ' + resp.status);
          const edgeRtt = Math.round(performance.now() - t0);

          NODES.forEach(function(n) {
            if (n.type !== 'server') return;
            const offset = Number(n.estOffset || 50);
            const estRtt = Math.max(offset + 25, Math.round(edgeRtt * 0.9 + offset));
            n.ping = estRtt;
            n.pingStr = '~' + estRtt + ' ms';
            const dot = estRtt < 80 ? '🟢' : (estRtt < 180 ? '🟡' : '🟠');
            n.specs[n.specs.length - 1] = ['边缘估算', dot + ' ~' + estRtt + ' ms (边缘 ' + edgeRtt + 'ms)'];
          });

          const badge = document.getElementById('clientLocBadge');
          if (badge) {
            badge.innerText = '📍 ' + CLIENT_INFO.city + ' (' + CLIENT_INFO.ip + ') · 边缘 ' + edgeRtt + 'ms';
          }
        } catch (e) {
          console.warn('Latency probe skipped:', e);
        }
      }
      setTimeout(runClientLatencyProbe, 500);
    })();
  </script>
</body>
</html>`;
}


function getSubnetPrefix(ip) {
  const s = String(ip || "");
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) {
    return s.split(".").slice(0, 3).join(".") + ".0/24";
  }
  if (s.includes(":")) {
    return s.split(":").slice(0, 4).join(":") + "::/64";
  }
  return s;
}

function analyzeTokenStats(stats, nowMs) {
  const count = stats?.count || 0;
  const ipsObj = stats?.ips || {};
  const entries = Object.entries(ipsObj).map(([ip, info]) => ({
    ip,
    country: info?.country || "CN",
    city: info?.city || "",
    ua: info?.ua || "",
    count: info?.count || 0,
    last_seen: info?.last_seen || "",
    ts: Date.parse(info?.last_seen || "") || 0,
  })).sort((a, b) => b.ts - a.ts);

  const dayMs = 86400 * 1000;
  const ips24h = entries.filter(e => e.ts > 0 && (nowMs - e.ts) <= dayMs);
  const ips7d = entries.filter(e => e.ts > 0 && (nowMs - e.ts) <= 7 * dayMs);
  const subnets24h = new Set(ips24h.map(e => getSubnetPrefix(e.ip))).size;
  const nonCn7d = ips7d.filter(e => String(e.country).toUpperCase() !== "CN");

  let level = "ok";
  let reason = "";
  if (ips24h.length >= 8 || subnets24h >= 6 || nonCn7d.length >= 3) {
    level = "high";
    reason = nonCn7d.length >= 3 ? `近7天${nonCn7d.length}个境外IP` : `24h多网段(${subnets24h})`;
  } else if (ips24h.length >= 5 || subnets24h >= 4 || nonCn7d.length >= 1) {
    level = "warn";
    reason = nonCn7d.length >= 1 ? `含7d境外IP(${nonCn7d[0].country})` : `24h跨网段(${subnets24h})`;
  }

  return { count, entries, ips24h, ips7d, subnets24h, nonCn7d, level, reason };
}

function getCurrentMonthKey(nowMs = Date.now()) {
  const cst = new Date(nowMs + 8 * 3600 * 1000);
  const y = cst.getUTCFullYear();
  const m = String(cst.getUTCMonth() + 1).padStart(2, "0");
  return `${y}-${m}`;
}

function formatTrafficBytes(bytes) {
  let n = Number(bytes || 0);
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let idx = 0;
  while (n >= 1024 && idx < units.length - 1) {
    n /= 1024;
    idx++;
  }
  return idx === 0 ? `${Math.round(n)} B` : `${n.toFixed(n >= 100 ? 1 : 2)} ${units[idx]}`;
}

async function listNodeTrafficRecords(portalKv, vmsMeta = {}) {
  const nodeIds = new Set(Object.keys(vmsMeta || {}));
  if (portalKv) {
    try {
      let cursor = undefined;
      do {
        const listed = await portalKv.list({ prefix: "traffic:node:", cursor });
        for (const item of (listed?.keys || [])) {
          const nid = String(item?.name || "").replace(/^traffic:node:/, "");
          if (nid) nodeIds.add(nid);
        }
        cursor = listed?.list_complete ? undefined : listed?.cursor;
      } while (cursor);
    } catch (e) {}
  }
  const orderedIds = [...nodeIds].sort();
  const records = {};
  if (portalKv && orderedIds.length > 0) {
    const vals = await Promise.all(
      orderedIds.map(async (nid) => {
        try {
          return await portalKv.get(`traffic:node:${nid}`, "json");
        } catch (e) {
          return null;
        }
      })
    );
    orderedIds.forEach((nid, i) => {
      if (vals[i]) records[nid] = vals[i];
    });
  }
  return { orderedIds, records };
}

async function handleMetricsReport(request, portalKv, runtimeCfg) {
  const notFound = () => new Response("404 Not Found", {
    status: 404,
    headers: { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8" }
  });
  const { reportSecret } = runtimeCfg;
  if (request.method !== "POST" || !reportSecret || !portalKv) {
    return notFound();
  }
  const nodeId = String(request.headers.get("X-Node-Id") || "").trim();
  const tsStr = String(request.headers.get("X-Timestamp") || "").trim();
  const sigHex = String(request.headers.get("X-Signature") || "").trim().toLowerCase();
  if (!/^[A-Za-z0-9_-]{4,40}$/.test(nodeId) || !/^\d{9,12}$/.test(tsStr) || !/^[0-9a-f]{64}$/.test(sigHex)) {
    return notFound();
  }
  const tsSec = Number(tsStr);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(tsSec) || Math.abs(nowSec - tsSec) > 300) {
    return notFound();
  }

  let rawBody = "";
  try {
    rawBody = await request.text();
  } catch (e) {
    return notFound();
  }
  if (!rawBody || rawBody.length > 32768) {
    return notFound();
  }

  const expectedSig = await hmacSha256Hex(reportSecret, `${nodeId}.${tsStr}.${rawBody}`);
  if (!timingSafeEqualStr(sigHex, expectedSig)) {
    return notFound();
  }

  let payload = null;
  try {
    payload = JSON.parse(rawBody);
  } catch (e) {
    return new Response(JSON.stringify({ ok: false, error: "Invalid JSON" }), {
      status: 400,
      headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
    });
  }

  const usersObj = payload?.users;
  if (!usersObj || typeof usersObj !== "object" || Array.isArray(usersObj)) {
    return new Response(JSON.stringify({ ok: false, error: "Missing users map" }), {
      status: 400,
      headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
    });
  }

  const sanitized = {};
  let totalDelta = 0;
  for (const [uid, rec] of Object.entries(usersObj)) {
    if (!/^[A-Za-z0-9_.-]{1,32}$/.test(uid)) continue;
    const up = Math.floor(Number(rec?.up || 0));
    const down = Math.floor(Number(rec?.down || 0));
    if (!Number.isFinite(up) || !Number.isFinite(down) || up < 0 || down < 0 || up > 1e15 || down > 1e15) {
      continue;
    }
    if (up > 0 || down > 0) {
      sanitized[uid] = { up, down };
      totalDelta += up + down;
    }
  }

  const monthKey = getCurrentMonthKey();
  const nowIso = new Date().toISOString();
  if (totalDelta === 0) {
    return new Response(JSON.stringify({ ok: true, skipped: true, month: monthKey, node_id: nodeId }), {
      status: 200,
      headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
    });
  }

  const kvKey = `traffic:node:${nodeId}`;
  let existing = null;
  try {
    existing = await portalKv.get(kvKey, "json");
  } catch (e) {}
  if (!existing || typeof existing !== "object") {
    existing = { node_id: nodeId, updated_at: nowIso, months: {} };
  }
  if (!existing.months || typeof existing.months !== "object") {
    existing.months = {};
  }
  if (!existing.months[monthKey] || typeof existing.months[monthKey] !== "object") {
    existing.months[monthKey] = {};
  }
  const monthBucket = existing.months[monthKey];
  for (const [uid, delta] of Object.entries(sanitized)) {
    const cur = monthBucket[uid] || { up: 0, down: 0 };
    monthBucket[uid] = {
      up: (Number(cur.up) || 0) + delta.up,
      down: (Number(cur.down) || 0) + delta.down
    };
  }
  existing.node_id = nodeId;
  existing.updated_at = nowIso;

  // 仅保留最近 6 个自然月统计，避免 KV Value 持续膨胀
  const monthKeys = Object.keys(existing.months).sort();
  while (monthKeys.length > 6) {
    const oldest = monthKeys.shift();
    delete existing.months[oldest];
  }

  await portalKv.put(kvKey, JSON.stringify(existing));
  return new Response(JSON.stringify({
    ok: true,
    month: monthKey,
    node_id: nodeId,
    accepted_users: Object.keys(sanitized).length
  }), {
    status: 200,
    headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
  });
}

function buildRelayPoolLookup(relayPoolsMeta = {}) {
  const byEntryExit = new Map();
  for (const [pid, pcfg] of Object.entries(relayPoolsMeta || {})) {
    const entryShort = String(pcfg?.entry_short_id || "");
    const exits = pcfg?.exits || {};
    for (const [ek, exMeta] of Object.entries(exits)) {
      if (entryShort && ek) {
        byEntryExit.set(`${entryShort}:${ek}`, {
          poolId: pid,
          exitKey: ek,
          exitTitle: exMeta?.title || ek
        });
      }
    }
  }
  return byEntryExit;
}

function formatQuotaInfoTag(poolStat) {
  const quotaGb = Number(poolStat?.quotaGb || 100);
  const resetDay = Number(poolStat?.resetDay || 1);
  const usedBytes = Number(poolStat?.usedBytes || 0);
  const quotaBytes = quotaGb * 1024 * 1024 * 1024;
  const remainBytes = Math.max(0, quotaBytes - usedBytes);
  const overBytes = Math.max(0, usedBytes - quotaBytes);
  if (usedBytes > quotaBytes) {
    return `⚠️ 落地超额: +${(overBytes / (1024 ** 3)).toFixed(1)}/${quotaGb}G (${resetDay}号重置)`;
  }
  return `📊 落地余量: ${(remainBytes / (1024 ** 3)).toFixed(1)}/${quotaGb}G (${resetDay}号重置)`;
}

async function computeRelayPoolStats(portalKv, runtimeCfg, preloadedRecords = null) {
  const relayPoolsMeta = runtimeCfg?.relayPoolsMeta || {};
  const poolIds = Object.keys(relayPoolsMeta);
  if (poolIds.length === 0) return {};
  const monthKey = getCurrentMonthKey();
  const statsMap = {};

  for (const pid of poolIds) {
    const pcfg = relayPoolsMeta[pid] || {};
    const entryShort = String(pcfg.entry_short_id || "");
    const exits = pcfg.exits || {};
    const quotaGb = Number(pcfg.quota_gb || 100);
    const resetDay = Number(pcfg.reset_day || 1);
    const offsetBytes = Number(pcfg.offset_bytes || 0);

    let rec = preloadedRecords ? preloadedRecords[entryShort] : null;
    if (!rec && portalKv && entryShort) {
      try {
        rec = await portalKv.get(`traffic:node:${entryShort}`, "json");
      } catch (e) {}
    }
    const mBucket = rec?.months?.[monthKey] || {};
    let up = 0;
    let down = 0;
    const byExit = {};
    for (const [uidKey, uval] of Object.entries(mBucket)) {
      const dotIdx = uidKey.indexOf(".");
      if (dotIdx <= 0) continue;
      const ek = uidKey.slice(dotIdx + 1);
      if (!Object.prototype.hasOwnProperty.call(exits, ek)) continue;
      const uUp = Number(uval?.up || 0);
      const uDn = Number(uval?.down || 0);
      up += uUp;
      down += uDn;
      const exTitle = exits[ek]?.title || ek;
      if (!byExit[exTitle]) byExit[exTitle] = { up: 0, down: 0 };
      byExit[exTitle].up += uUp;
      byExit[exTitle].down += uDn;
    }
    const usedBytes = up + down + offsetBytes;
    const quotaBytes = quotaGb * 1024 * 1024 * 1024;
    const remainBytes = Math.max(0, quotaBytes - usedBytes);
    const pct = quotaBytes > 0 ? Math.min(999, (usedBytes / quotaBytes) * 100) : 0;
    const stat = {
      poolId: pid,
      label: pcfg.label || "落地IP",
      group: pcfg.group || "🌐 落地IP",
      entryShort,
      quotaGb,
      resetDay,
      quotaBytes,
      usedBytes,
      remainBytes,
      up,
      down,
      pct,
      updatedAt: rec?.updated_at || "",
      byExit
    };
    stat.infoTag = formatQuotaInfoTag(stat);
    statsMap[pid] = stat;
  }
  return statsMap;
}

async function renderAdminDashboard(origin, portalKv, runtimeCfg) {
  const { whitelistMap, adminKey, accountsMap, vmsMeta, relayPoolsMeta } = runtimeCfg;
  const tokens = Object.keys(whitelistMap).sort((a, b) => {
    const aAdm = isAdminIdentity(whitelistMap[a]) ? 0 : 1;
    const bAdm = isAdminIdentity(whitelistMap[b]) ? 0 : 1;
    return aAdm - bAdm;
  });
  const nowMs = Date.now();
  const monthKey = getCurrentMonthKey(nowMs);
  const { orderedIds: nodeIds, records: nodeRecords } = await listNodeTrafficRecords(portalKv, vmsMeta);
  const poolExitLookup = buildRelayPoolLookup(relayPoolsMeta);
  const poolStats = await computeRelayPoolStats(portalKv, runtimeCfg, nodeRecords);
  const knownUids = new Set(Object.values(accountsMap || {}).map(a => a?.uid).filter(Boolean));

  // 汇总每个节点本月流量总计 & 构建 uid -> 各节点/落地池流量索引
  const userTrafficByUid = {};
  const nodeSummaryCards = [];
  for (const nid of nodeIds) {
    const meta = vmsMeta?.[nid] || {};
    const nLabel = meta.label || nid;
    const rec = nodeRecords[nid];
    const mBucket = rec?.months?.[monthKey] || {};
    let nUp = 0;
    let nDown = 0;
    for (const [uidKey, uval] of Object.entries(mBucket)) {
      const up = Number(uval?.up || 0);
      const down = Number(uval?.down || 0);
      nUp += up;
      nDown += down;
      let baseUid = uidKey;
      let poolMatch = null;
      let retiredExit = false;
      const dotIdx = uidKey.indexOf(".");
      if (dotIdx > 0) {
        const candBase = uidKey.slice(0, dotIdx);
        const candExit = uidKey.slice(dotIdx + 1);
        poolMatch = poolExitLookup.get(`${nid}:${candExit}`) || null;
        if (poolMatch) {
          baseUid = candBase;
        } else if (knownUids.has(candBase)) {
          baseUid = candBase;
          retiredExit = true;
        }
      }
      if (!userTrafficByUid[baseUid]) {
        userTrafficByUid[baseUid] = { up: 0, down: 0, byNode: {}, byPool: {}, byPoolExit: {}, byRetiredExit: 0 };
      }
      userTrafficByUid[baseUid].up += up;
      userTrafficByUid[baseUid].down += down;
      if (poolMatch) {
        const pid = poolMatch.poolId;
        if (!userTrafficByUid[baseUid].byPool[pid]) userTrafficByUid[baseUid].byPool[pid] = { up: 0, down: 0 };
        userTrafficByUid[baseUid].byPool[pid].up += up;
        userTrafficByUid[baseUid].byPool[pid].down += down;
        if (!userTrafficByUid[baseUid].byPoolExit[pid]) userTrafficByUid[baseUid].byPoolExit[pid] = {};
        const exCur = userTrafficByUid[baseUid].byPoolExit[pid][poolMatch.exitTitle] || { up: 0, down: 0 };
        exCur.up += up;
        exCur.down += down;
        userTrafficByUid[baseUid].byPoolExit[pid][poolMatch.exitTitle] = exCur;
      } else if (retiredExit) {
        userTrafficByUid[baseUid].byRetiredExit += up + down;
      } else {
        const nbCur = userTrafficByUid[baseUid].byNode[nid] || { up: 0, down: 0 };
        nbCur.up += up;
        nbCur.down += down;
        userTrafficByUid[baseUid].byNode[nid] = nbCur;
      }
    }
    const updStr = rec?.updated_at
      ? new Date(rec.updated_at).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai" })
      : "本月尚无流量上报";
    nodeSummaryCards.push(`
      <div class="stat-card">
        <div class="stat-head">
          <span>${escapeHtml(nLabel)} <small style="color:#64748b;">(${escapeHtml(nid)})</small></span>
          <span class="stat-pill">${escapeHtml(monthKey)}</span>
        </div>
        <div class="stat-total">${escapeHtml(formatTrafficBytes(nUp + nDown))}</div>
        <div class="stat-sub">↑ ${escapeHtml(formatTrafficBytes(nUp))} &nbsp;·&nbsp; ↓ ${escapeHtml(formatTrafficBytes(nDown))}</div>
        <div class="stat-meta">最后上报: ${escapeHtml(updStr)}</div>
      </div>
    `);
  }

  for (const p of Object.values(poolStats)) {
    const pctClamped = Math.max(0, Math.min(100, Number(p.pct || 0)));
    const barColor = pctClamped >= 90 ? "#ef4444" : (pctClamped >= 70 ? "#f59e0b" : "#34d399");
    const isOver = p.usedBytes > p.quotaBytes;
    const exitTop = Object.entries(p.byExit || {})
      .map(([et, ev]) => [et, Number(ev.up || 0) + Number(ev.down || 0)])
      .filter(([, tot]) => tot > 0)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 4)
      .map(([et, tot]) => `${escapeHtml(et)} ${escapeHtml(formatTrafficBytes(tot))}`)
      .join(" · ");
    nodeSummaryCards.push(`
      <div class="stat-card" style="border-color:rgba(34,211,238,0.4);">
        <div class="stat-head">
          <span>🌐 ${escapeHtml(p.label)}共享池 <small style="color:#64748b;">(${escapeHtml(p.quotaGb)}GB · ${escapeHtml(p.resetDay)}号重置)</small></span>
          <span class="stat-pill">${escapeHtml(monthKey)}</span>
        </div>
        <div class="stat-total" style="color:${isOver ? '#f87171' : '#22d3ee'};">
          ${isOver ? `超额 +${escapeHtml(formatTrafficBytes(p.usedBytes - p.quotaBytes))}` : `余 ${escapeHtml(formatTrafficBytes(p.remainBytes))}`}
        </div>
        <div style="width:100%;height:6px;background:#0f172a;border-radius:999px;overflow:hidden;margin:0.45rem 0 0.35rem;border:1px solid #334155;">
          <div style="width:${pctClamped.toFixed(1)}%;height:100%;background:${barColor};"></div>
        </div>
        <div class="stat-sub">已用 ${escapeHtml(formatTrafficBytes(p.usedBytes))} (${Number(p.pct || 0).toFixed(1)}%) · ↑ ${escapeHtml(formatTrafficBytes(p.up))} / ↓ ${escapeHtml(formatTrafficBytes(p.down))}</div>
        <div class="stat-meta">${exitTop || "本月尚无落地转发消耗"}</div>
      </div>
    `);
  }

  let rows = "";
  const seenUids = new Set();

  for (const tk of tokens) {
    let stats = null;
    try {
      if (portalKv) {
        stats = await portalKv.get(`token:${tk}`, "json");
      }
    } catch (e) {}

    const name = whitelistMap[tk];
    const accObj = accountsMap?.[tk] || {};
    const uid = accObj.uid || "";
    if (uid) seenUids.add(uid);
    const uTraffic = (uid && userTrafficByUid[uid]) ? userTrafficByUid[uid] : { up: 0, down: 0, byNode: {}, byPool: {}, byPoolExit: {} };
    const uTotal = uTraffic.up + uTraffic.down;

    const perNodeParts = nodeIds.map(nid => {
      const nb = uTraffic.byNode[nid];
      if (!nb || (nb.up + nb.down) <= 0) return "";
      const nLabel = vmsMeta?.[nid]?.label || nid;
      return `${escapeHtml(nLabel)}: <strong>${escapeHtml(formatTrafficBytes(nb.up + nb.down))}</strong>`;
    }).filter(Boolean);
    for (const [pid, pb] of Object.entries(uTraffic.byPool || {})) {
      if (!pb || (pb.up + pb.down) <= 0) continue;
      const pLabel = relayPoolsMeta?.[pid]?.label || pid;
      const exList = Object.entries(uTraffic.byPoolExit?.[pid] || {})
        .map(([et, ev]) => [et, Number(ev.up || 0) + Number(ev.down || 0)])
        .filter(([, tot]) => tot > 0)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 3)
        .map(([et, tot]) => `${escapeHtml(et)} ${escapeHtml(formatTrafficBytes(tot))}`)
        .join(" / ");
      perNodeParts.push(`🌐 ${escapeHtml(pLabel)}: <strong>${escapeHtml(formatTrafficBytes(pb.up + pb.down))}</strong>${exList ? ` <small style="color:#94a3b8;">(${exList})</small>` : ""}`);
    }
    if (uTraffic.byRetiredExit > 0) {
      perNodeParts.push(`已下线落地: <strong>${escapeHtml(formatTrafficBytes(uTraffic.byRetiredExit))}</strong>`);
    }
    const nodeBreakdownHtml = perNodeParts.join("<br>") || `<span style="color:#64748b;">暂无消耗</span>`;

    const analysis = analyzeTokenStats(stats, nowMs);
    const { count, entries, ips24h, ips7d, subnets24h, level, reason } = analysis;
    const lastSeen = stats?.last_seen ? new Date(stats.last_seen).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai" }) : "未访问";

    let riskBadge = `<span class="badge" style="background:#064e3b;color:#6ee7b7;">🟢 正常自用</span>`;
    if (level === "high") {
      riskBadge = `<span class="badge" style="background:#7f1d1d;color:#fca5a5;">🔴 极高危 (${escapeHtml(reason)})</span>`;
    } else if (level === "warn") {
      riskBadge = `<span class="badge" style="background:#78350f;color:#fde68a;">🟡 重点关注 (${escapeHtml(reason)})</span>`;
    }

    let ipDetails = entries.slice(0, 4).map(item => {
      const isForeign = String(item.country).toUpperCase() !== "CN";
      const uaHint = item.ua ? ` · ${escapeHtml(item.ua.split(" ")[0].slice(0, 18))}` : "";
      const tag = `${escapeHtml(item.ip)} (${escapeHtml(item.country)}${uaHint})`;
      return isForeign ? `<span style="color:#fca5a5;font-weight:600;">⚠️ ${tag}</span>` : tag;
    }).join("<br>");
    if (entries.length > 4) ipDetails += `<br><span style="color:#64748b;">…等共 ${entries.length} 个历史 IP</span>`;
    if (!ipDetails) ipDetails = `<span style="color:#64748b;">无记录</span>`;

    const maskedTk = maskToken(tk);
    const resetId = await hmacSha256Hex(adminKey, "portal-reset-id-v2:" + tk);
    const uidBadge = uid ? ` <span style="color:#38bdf8;font-weight:600;">[${escapeHtml(uid)}]</span>` : "";
    const resetTrafficBtn = uid
      ? `<button class="btn-reset" data-uid="${escapeHtml(uid)}" data-label="${escapeHtml(name)}" onclick="resetTraffic(this.dataset.uid, this.dataset.label)">清流量</button>`
      : "";
    rows += `
      <tr>
        <td><strong>${escapeHtml(name)}</strong>${uidBadge}<br><small style="color:#94a3b8;">${escapeHtml(maskedTk)}</small></td>
        <td>
          <span style="font-weight:700;color:${uTotal > 0 ? '#38bdf8' : '#64748b'};font-size:0.95rem;">${escapeHtml(formatTrafficBytes(uTotal))}</span>
          <br><small style="color:#94a3b8;">↑ ${escapeHtml(formatTrafficBytes(uTraffic.up))} / ↓ ${escapeHtml(formatTrafficBytes(uTraffic.down))}</small>
        </td>
        <td><small style="color:#cbd5e1;line-height:1.5;display:inline-block;">${nodeBreakdownHtml}</small></td>
        <td>
          <span style="font-weight:700;color:${subnets24h >= 4 ? '#f87171' : '#34d399'}">${ips24h.length}</span> IP /
          <span style="font-weight:700;color:${subnets24h >= 4 ? '#f87171' : '#38bdf8'}">${subnets24h}</span> 段
          <br><small style="color:#64748b;">7d: ${ips7d.length} IP · 累计 ${count} 次</small>
        </td>
        <td><small style="color:#cbd5e1;line-height:1.5;display:inline-block;">${ipDetails}</small></td>
        <td><small style="color:#94a3b8;">${escapeHtml(lastSeen)}</small></td>
        <td>${riskBadge}</td>
        <td>
          <div style="display:flex;gap:0.35rem;flex-wrap:wrap;">
            <button class="btn-reset" data-reset-id="${escapeHtml(resetId)}" data-masked="${escapeHtml(maskedTk)}" data-label="${escapeHtml(name)}" onclick="resetRecord(this.dataset.resetId, this.dataset.label, this.dataset.masked)">清访问</button>
            ${resetTrafficBtn}
          </div>
        </td>
      </tr>
    `;
  }

  // 展示已注销/过渡账号（如 legacy 等）的残留本月流量
  const orphanUidRows = Object.entries(userTrafficByUid)
    .filter(([uid, v]) => !seenUids.has(uid) && (v.up + v.down) > 0)
    .map(([uid, v]) => {
      const perNode = nodeIds.map(nid => {
        const nb = v.byNode[nid];
        if (!nb || (nb.up + nb.down) <= 0) return "";
        return `${escapeHtml(vmsMeta?.[nid]?.label || nid)}: ${escapeHtml(formatTrafficBytes(nb.up + nb.down))}`;
      }).filter(Boolean).join(" / ");
      return `<tr>
        <td><strong>历史/未归属</strong> <span style="color:#fbbf24;">[${escapeHtml(uid)}]</span></td>
        <td><span style="font-weight:700;color:#fbbf24;">${escapeHtml(formatTrafficBytes(v.up + v.down))}</span><br><small style="color:#94a3b8;">↑ ${escapeHtml(formatTrafficBytes(v.up))} / ↓ ${escapeHtml(formatTrafficBytes(v.down))}</small></td>
        <td><small style="color:#cbd5e1;">${perNode}</small></td>
        <td colspan="4"><small style="color:#64748b;">已不在白名单的旧账号标识流量</small></td>
        <td><button class="btn-reset" data-uid="${escapeHtml(uid)}" data-label="${escapeHtml(uid)}" onclick="resetTraffic(this.dataset.uid, this.dataset.label)">清流量</button></td>
      </tr>`;
    }).join("");

  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>网关安全审计与账号流量看板</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    body { background: #0f172a; color: #f8fafc; padding: 2rem 1rem; display: flex; justify-content: center; }
    .container { max-width: 1280px; width: 100%; }
    .header { margin-bottom: 1.5rem; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 1rem; border-bottom: 1px solid #334155; padding-bottom: 1rem; }
    .header-actions { display: flex; gap: 0.6rem; align-items: center; flex-wrap: wrap; }
    h1 { font-size: 1.5rem; font-weight: 700; color: #fff; }
    .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 1rem; margin-bottom: 1.5rem; }
    .stat-card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 1.1rem 1.25rem; box-shadow: 0 8px 20px rgba(0,0,0,0.35); }
    .stat-head { display: flex; justify-content: space-between; align-items: center; font-weight: 700; color: #e2e8f0; margin-bottom: 0.5rem; }
    .stat-pill { background: rgba(56, 189, 248, 0.14); color: #38bdf8; border: 1px solid rgba(56, 189, 248, 0.35); padding: 0.12rem 0.5rem; border-radius: 999px; font-size: 0.72rem; }
    .stat-total { font-size: 1.55rem; font-weight: 800; color: #34d399; letter-spacing: 0.01em; }
    .stat-sub { font-size: 0.82rem; color: #cbd5e1; margin-top: 0.3rem; }
    .stat-meta { font-size: 0.75rem; color: #64748b; margin-top: 0.45rem; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; overflow-x: auto; box-shadow: 0 10px 25px rgba(0,0,0,0.4); }
    table { width: 100%; border-collapse: collapse; text-align: left; }
    th { background: #0f172a; padding: 0.9rem 0.9rem; font-size: 0.78rem; color: #94a3b8; font-weight: 600; text-transform: uppercase; border-bottom: 1px solid #334155; white-space: nowrap; }
    td { padding: 0.85rem 0.9rem; font-size: 0.86rem; border-bottom: 1px solid #334155; vertical-align: middle; }
    tr:last-child td { border-bottom: none; }
    tr:hover { background: #243248; }
    .badge { padding: 0.25rem 0.55rem; border-radius: 4px; font-size: 0.75rem; font-weight: 600; white-space: nowrap; }
    .btn-primary { background: #38bdf8; color: #0f172a; border: none; padding: 0.5rem 0.95rem; border-radius: 6px; font-weight: 700; cursor: pointer; font-size: 0.84rem; }
    .btn-primary:hover { background: #0ea5e9; }
    .btn-danger { background: rgba(239, 68, 68, 0.15); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.45); padding: 0.5rem 0.95rem; border-radius: 6px; font-weight: 700; cursor: pointer; font-size: 0.84rem; }
    .btn-danger:hover { background: rgba(239, 68, 68, 0.3); }
    .btn-reset { background: transparent; color: #94a3b8; border: 1px solid #475569; padding: 0.28rem 0.58rem; border-radius: 6px; font-size: 0.76rem; font-weight: 600; cursor: pointer; white-space: nowrap; }
    .btn-reset:hover { color: #fca5a5; border-color: #ef4444; background: rgba(239, 68, 68, 0.12); }
    .toast { position: fixed; bottom: 2rem; left: 50%; transform: translateX(-50%); background: #10b981; color: #fff; padding: 0.55rem 1.4rem; border-radius: 20px; font-size: 0.875rem; opacity: 0; transition: opacity 0.25s; pointer-events: none; z-index: 100; }
    .toast.show { opacity: 1; }
    .tips { background: #1e293b; border-left: 4px solid #38bdf8; padding: 1rem; border-radius: 8px; margin-top: 1.5rem; font-size: 0.86rem; color: #94a3b8; line-height: 1.65; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div>
        <h1>🛡️ 私有网关安全审计与账号流量看板</h1>
        <small style="color:#94a3b8;">一人一密实时流量统计（1h 增量上报 · 空闲跳过 · 统计周期 ${escapeHtml(monthKey)}） + 24h 防泄露滑动窗口</small>
      </div>
      <div class="header-actions">
        <button class="btn-danger" onclick="resetRecord('__ALL__', '全部白名单访问记录')">🧹 清访问日志</button>
        ${Object.keys(poolStats).length > 0 ? `<button class="btn-danger" onclick="resetTraffic('__POOL_landing__', '落地IP共享池')">🌐 清落地池流量</button>` : ""}
        <button class="btn-danger" onclick="resetTraffic('__ALL__', '全部账号本月流量')">📊 清本月流量</button>
        <button class="btn-primary" onclick="location.reload()">🔄 刷新数据</button>
      </div>
    </div>

    ${nodeSummaryCards.length > 0 ? `<div class="stats-grid">${nodeSummaryCards.join("")}</div>` : ""}

    <div class="card">
      <table>
        <thead>
          <tr>
            <th>授权身份</th>
            <th>本月总流量 (${escapeHtml(monthKey)})</th>
            <th>分节点实耗明细</th>
            <th>24h 活跃 (IP/网段)</th>
            <th>活跃来源明细 (最新优先)</th>
            <th>最近一次活跃</th>
            <th>泄露风险评级</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody>
          ${rows}
          ${orphanUidRows}
        </tbody>
      </table>
    </div>

    <div class="tips">
      <strong>💡 流量统计与防泄露说明：</strong><br>
      1. <strong>一人一密与中转口径</strong>：各白名单账号按独立凭据在服务端精确统计上/下行字节，每小时增量上报至边缘 KV（无增量自动跳过零写入）。注意使用「美南-中转 / UDP中转」时，流量同时经过日本与美南两台小鸡，<strong>双节点会各自如实计入自身消耗</strong>，请结合「分节点实耗明细」核对各小鸡月流量配额。<br>
      2. <strong>正常自用防泄露</strong>：开启订阅自动更新或 Wi-Fi/4G 基站漫游不再误报；只要 <strong>24 小时内 ≤ 3 个 /24 网段（≤ 4 个 IP）且近 7 天无境外非 CN IP</strong>，均判定为 🟢 正常自用。<br>
      3. <strong>单点阻断</strong>：确认某账号泄露或超额时，在 <code>nodes_registry.json</code> 移除对应 Token 后运行 <code>narwhal_cli.py sync-users</code> 即可秒级吊销其独立节点凭据，不影响其他账号。
    </div>
  </div>
  <div id="toast" class="toast"></div>
  <script>
    if (window.location.search) {
      history.replaceState(null, "", "/admin");
    }
    function showToast(msg, isErr) {
      const t = document.getElementById("toast");
      t.textContent = msg;
      t.style.background = isErr ? "#ef4444" : "#10b981";
      t.classList.add("show");
      setTimeout(() => t.classList.remove("show"), 2200);
    }
    async function resetRecord(targetId, label, masked) {
      const tip = targetId === "__ALL__"
        ? "确认清空【全部】白名单 Token 的访问记录吗？此操作不可撤销。"
        : ("确认重置【" + label + " (" + (masked || "***") + ")】的访问记录吗？");
      if (!confirm(tip)) return;
      try {
        const res = await fetch("/admin/reset", {
          method: "POST",
          credentials: "same-origin",
          headers: {
            "Content-Type": "application/json",
            "X-Admin-Action": "1"
          },
          body: JSON.stringify(targetId === "__ALL__" ? { scope: "access", token: "__ALL__" } : { scope: "access", token_hash: targetId })
        });
        if (!res.ok) throw new Error("HTTP " + res.status);
        const data = await res.json();
        showToast("已重置 " + (data.cleared?.length || 0) + " 条访问记录");
        setTimeout(() => location.reload(), 650);
      } catch (e) {
        showToast("重置失败: " + e.message, true);
      }
    }
    async function resetTraffic(uid, label) {
      const tip = uid === "__ALL__"
        ? "确认清零【全部账号】本月 (${escapeHtml(monthKey)}) 的流量统计吗？"
        : ("确认清零【" + label + " (" + uid + ")】本月 (${escapeHtml(monthKey)}) 的流量统计吗？");
      if (!confirm(tip)) return;
      try {
        const res = await fetch("/admin/reset", {
          method: "POST",
          credentials: "same-origin",
          headers: {
            "Content-Type": "application/json",
            "X-Admin-Action": "1"
          },
          body: JSON.stringify({ scope: "traffic", uid: uid })
        });
        if (!res.ok) throw new Error("HTTP " + res.status);
        const data = await res.json();
        showToast("已清零 " + (data.cleared?.length || 0) + " 项流量统计");
        setTimeout(() => location.reload(), 650);
      } catch (e) {
        showToast("清零失败: " + e.message, true);
      }
    }
  </script>
</body>
</html>`;
}

async function recordAccess(token, request, pathname, portalKv) {
  try {
    if (!portalKv) return;
    const ip = request.headers.get("cf-connecting-ip") || "unknown";
    const country = request.headers.get("cf-ipcountry") || "CN";
    const city = request?.cf?.city || request.headers.get("cf-ipcity") || "";
    const ua = (request.headers.get("user-agent") || "unknown").slice(0, 100);
    const nowMs = Date.now();
    const now = new Date(nowMs).toISOString();

    const key = `token:${token}`;
    let data = await portalKv.get(key, "json");
    if (!data) {
      data = { count: 0, first_seen: now, last_seen: now, last_kv_write: 0, ips: {}, uas: {} };
    }

    if (!data.ips) data.ips = {};
    const existingIpCount = Object.keys(data.ips).length;
    const isNewIp = !data.ips[ip];
    const lastWrite = data.last_kv_write || 0;

    // 节流保护：独立 IP < 15 时新 IP 必写以秒级告警；老 IP 或已达 >= 15 个高危阈值的新 IP 统一至少间隔 5 分钟 (300000ms) 才写入 KV
    if ((!isNewIp || existingIpCount >= 15) && (nowMs - lastWrite < 300000)) {
      return;
    }

    data.count = (data.count || 0) + 1;
    data.last_seen = now;
    data.last_kv_write = nowMs;

    if (isNewIp) {
      data.ips[ip] = { country, city, ua, first_seen: now, count: 0 };
    } else {
      data.ips[ip].country = country;
      if (city) data.ips[ip].city = city;
      data.ips[ip].ua = ua;
    }
    data.ips[ip].count = (data.ips[ip].count || 0) + 1;
    data.ips[ip].last_seen = now;

    // 智能淘汰：超出 50 个 IP 时淘汰访问频次最低且最早失活的边缘 IP，保护常驻主力自用 IP
    const ipEntries = Object.entries(data.ips);
    if (ipEntries.length > 50) {
      const candidates = ipEntries
        .filter(([k]) => k !== ip)
        .sort((a, b) => {
          const cDiff = (a[1]?.count || 0) - (b[1]?.count || 0);
          if (cDiff !== 0) return cDiff;
          return String(a[1]?.last_seen || "").localeCompare(String(b[1]?.last_seen || ""));
        });
      while (Object.keys(data.ips).length > 50 && candidates.length > 0) {
        const [evictIp] = candidates.shift();
        delete data.ips[evictIp];
      }
    }

    if (!data.uas) data.uas = {};
    data.uas[ua] = (data.uas[ua] || 0) + 1;
    const uaEntries = Object.entries(data.uas);
    if (uaEntries.length > 20) {
      const uaCandidates = uaEntries
        .filter(([k]) => k !== ua)
        .sort((a, b) => (a[1] || 0) - (b[1] || 0));
      while (Object.keys(data.uas).length > 20 && uaCandidates.length > 0) {
        const [evictUa] = uaCandidates.shift();
        delete data.uas[evictUa];
      }
    }

    await portalKv.put(key, JSON.stringify(data));
  } catch (err) {
    console.error("KV record error:", err);
  }
}

export default {
  async fetch(request, env, ctx) {
    return handleRequest(request, env, ctx);
  }
};

async function verifyAdminCookie(request, adminKey) {
  if (!adminKey) return false;
  const cookieVal = getCookieValue(request.headers.get("Cookie"), "admin_session");
  if (!cookieVal || !cookieVal.includes(".")) return false;
  const parts = cookieVal.split(".");
  const expMs = Number(parts[0]);
  const sig = parts[1] || "";
  if (!Number.isFinite(expMs) || Date.now() >= expMs) return false;
  const expectedSig = await hmacSha256Hex(adminKey, "portal-admin-session-v3:" + String(expMs));
  return timingSafeEqualStr(sig, expectedSig);
}

async function handleRequest(request, env, ctx) {
  const portalKv = env?.PORTAL_KV;
  const runtimeCfg = getRuntimeConfig(env);
  const { whitelistMap, adminKey, nodes, accountsMap, vmsMeta } = runtimeCfg;
  const url = new URL(request.url);
  const path = url.pathname;

  // 0. 非白名单静态路径（如 /favicon.ico）直接 404，不触发 KV
  if (!ALLOWED_PATHS.has(path)) {
    return new Response("404 Not Found", {
      status: 404,
      headers: {
        ...SECURITY_HEADERS,
        "Content-Type": "text/plain; charset=utf-8"
      }
    });
  }

  // 0b. 服务端小鸡单向上报流量增量接口（独立 REPORT_SECRET HMAC 鉴权，非法一律隐身 404）
  if (path === "/api/metrics") {
    return handleMetricsReport(request, portalKv, runtimeCfg);
  }

  // 1. 隐藏管理员审计看板路由与重置接口
  if (path === "/admin/reset") {
    if (!(await verifyAdminCookie(request, adminKey))) {
      return new Response("404 Not Found", {
        status: 404,
        headers: { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8" }
      });
    }
    if (request.method !== "POST") {
      return new Response("Method Not Allowed", {
        status: 405,
        headers: { ...SECURITY_HEADERS, "Allow": "POST", "Content-Type": "text/plain; charset=utf-8" }
      });
    }
    const reqOrigin = request.headers.get("Origin");
    if (request.headers.get("X-Admin-Action") !== "1" || reqOrigin !== url.origin) {
      return new Response("Forbidden", {
        status: 403,
        headers: { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8" }
      });
    }

    let body = {};
    try {
      body = await request.json();
    } catch (e) {
      return new Response(JSON.stringify({ ok: false, error: "Invalid JSON" }), {
        status: 400,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
      });
    }

    const scope = String(body?.scope || "access");
    const cleared = [];
    if (portalKv && scope === "traffic") {
      const targetUid = String(body?.uid || "");
      const monthKey = getCurrentMonthKey();
      const { orderedIds, records } = await listNodeTrafficRecords(portalKv, vmsMeta);
      const poolLookup = buildRelayPoolLookup(runtimeCfg.relayPoolsMeta);
      for (const nid of orderedIds) {
        const rec = records[nid];
        if (!rec?.months?.[monthKey]) continue;
        const mBucket = rec.months[monthKey];
        if (targetUid === "__ALL__") {
          rec.months[monthKey] = {};
          await portalKv.put(`traffic:node:${nid}`, JSON.stringify(rec));
          cleared.push(`${nid}:${monthKey}`);
        } else if (targetUid.startsWith("__POOL_") && targetUid.endsWith("__")) {
          const pidTarget = targetUid.slice(7, -2);
          const delKeys = Object.keys(mBucket).filter(k => {
            const dotIdx = k.indexOf(".");
            return dotIdx > 0 && poolLookup.get(`${nid}:${k.slice(dotIdx + 1)}`)?.poolId === pidTarget;
          });
          if (delKeys.length > 0) {
            for (const dk of delKeys) delete mBucket[dk];
            await portalKv.put(`traffic:node:${nid}`, JSON.stringify(rec));
            cleared.push(`${nid}:pool:${pidTarget}`);
          }
        } else if (targetUid) {
          const delKeys = Object.keys(mBucket).filter(k => k === targetUid || k.startsWith(`${targetUid}.`));
          if (delKeys.length > 0) {
            for (const dk of delKeys) delete mBucket[dk];
            await portalKv.put(`traffic:node:${nid}`, JSON.stringify(rec));
            cleared.push(`${nid}:${targetUid}`);
          }
        }
      }
      return new Response(JSON.stringify({ ok: true, cleared }), {
        status: 200,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
      });
    }

    const target = String(body?.token || "");
    const targetHash = String(body?.token_hash || "");
    if (portalKv) {
      if (target === "__ALL__") {
        const keySet = new Set(Object.keys(whitelistMap).map(tk => `token:${tk}`));
        try {
          let cursor = undefined;
          do {
            const listed = await portalKv.list({ prefix: "token:", cursor });
            for (const item of (listed?.keys || [])) {
              if (item?.name) keySet.add(item.name);
            }
            cursor = listed?.list_complete ? undefined : listed?.cursor;
          } while (cursor);
        } catch (e) {}
        await Promise.all([...keySet].map(k => portalKv.delete(k)));
        for (const k of keySet) cleared.push(maskToken(k.replace(/^token:/, "")));
      } else if (targetHash) {
        let matchedTk = null;
        for (const tk of Object.keys(whitelistMap)) {
          const expectedHash = await hmacSha256Hex(adminKey, "portal-reset-id-v2:" + tk);
          if (timingSafeEqualStr(targetHash, expectedHash)) {
            matchedTk = tk;
            break;
          }
        }
        if (!matchedTk) {
          return new Response(JSON.stringify({ ok: false, error: "Unknown token" }), {
            status: 400,
            headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
          });
        }
        await portalKv.delete(`token:${matchedTk}`);
        cleared.push(maskToken(matchedTk));
      } else if (Object.prototype.hasOwnProperty.call(whitelistMap, target)) {
        await portalKv.delete(`token:${target}`);
        cleared.push(maskToken(target));
      } else {
        return new Response(JSON.stringify({ ok: false, error: "Unknown token" }), {
          status: 400,
          headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
        });
      }
    }

    return new Response(JSON.stringify({ ok: true, cleared }), {
      status: 200,
      headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
    });
  }

  if (path === "/admin") {
    const queryKey = url.searchParams.get("key");
    let authorized = false;
    let viaQuery = false;

    if (queryKey && adminKey) {
      const expectedKeyHash = await hmacSha256Hex(adminKey, "portal-admin-key-v2:" + adminKey);
      const queryHash = await hmacSha256Hex(adminKey, "portal-admin-key-v2:" + queryKey);
      if (timingSafeEqualStr(queryHash, expectedKeyHash)) {
        authorized = true;
        viaQuery = true;
      }
    } else if (await verifyAdminCookie(request, adminKey)) {
      authorized = true;
    }

    if (!authorized) {
      return new Response("404 Not Found", {
        status: 404,
        headers: {
          ...SECURITY_HEADERS,
          "Content-Type": "text/plain; charset=utf-8"
        }
      });
    }

    if (viaQuery) {
      const expMs = Date.now() + 86400 * 1000;
      const sessionSig = await hmacSha256Hex(adminKey, "portal-admin-session-v3:" + String(expMs));
      return new Response(null, {
        status: 302,
        headers: {
          ...SECURITY_HEADERS,
          "Location": "/admin",
          "Cache-Control": "no-store",
          "Set-Cookie": `admin_session=${expMs}.${sessionSig}; Path=/admin; Max-Age=86400; SameSite=Lax; Secure; HttpOnly`
        }
      });
    }

    const adminHtml = await renderAdminDashboard(url.origin, portalKv, runtimeCfg);
    return new Response(adminHtml, {
      headers: {
        ...HTML_SECURITY_HEADERS,
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store"
      }
    });
  }

  // 2. 提取用户 Token（优先 URL query，其次 Cookie）
  const queryToken = url.searchParams.get("token");
  const rawCookieToken = getCookieValue(request.headers.get("Cookie"), "sub_token");
  let cookieToken = rawCookieToken;
  if (rawCookieToken) {
    try { cookieToken = decodeURIComponent(rawCookieToken); } catch (e) {}
  }
  const token = queryToken || cookieToken;

  if (!token || !Object.prototype.hasOwnProperty.call(whitelistMap, token)) {
    return new Response("404 Not Found", {
      status: 404,
      headers: {
        ...SECURITY_HEADERS,
        "Content-Type": "text/plain; charset=utf-8"
      }
    });
  }

  const isAdminUser = isAdminIdentity(whitelistMap[token]);

  // 轻量延迟探针端点（仅 Cookie/Token 鉴权，不触发 KV 写入）
  if (path === "/ping") {
    return new Response("ok", {
      status: 200,
      headers: {
        ...SECURITY_HEADERS,
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store"
      }
    });
  }

  // 控制台 UI 首次携带 ?token= 访问时，先 302 种下 HttpOnly Cookie 重定向至 /（由落地 GET / 记录一次 KV，消除 302 双重 KV 读取）
  if ((path === "/" || path === "/index.html") && queryToken) {
    return new Response(null, {
      status: 302,
      headers: {
        ...SECURITY_HEADERS,
        "Location": "/",
        "Cache-Control": "no-store",
        "Set-Cookie": `sub_token=${encodeURIComponent(token)}; Path=/; Max-Age=2592000; SameSite=Lax; Secure; HttpOnly`
      }
    });
  }

  const scheduleRecord = () => {
    if (ctx && ctx.waitUntil) {
      ctx.waitUntil(recordAccess(token, request, path, portalKv));
    } else {
      recordAccess(token, request, path, portalKv);
    }
  };

  const userNodes = resolveNodesForToken(nodes, token, accountsMap, isAdminUser);

  // 3. Base64 通用订阅源（v2rayN/NekoBox 下发纯直连；识别 Shadowrocket UA 自动输出含 dialer-proxy 链式中转 YAML，支持 ?format=base64 强制直连）
  if (path === "/sub.txt") {
    scheduleRecord();
    const ua = request.headers.get("user-agent") || "";
    const forceFormat = (url.searchParams.get("format") || "").toLowerCase();
    if (forceFormat !== "base64" && /shadowrocket/i.test(ua)) {
      const poolStats = await computeRelayPoolStats(portalKv, runtimeCfg);
      const srYaml = generateShadowrocketYaml(userNodes, poolStats);
      return new Response(srYaml, {
        headers: buildSubscriptionHeaders("私有极速网关", "sub-shadowrocket.yaml", "text/yaml; charset=utf-8", { "Vary": "User-Agent" })
      });
    }
    const links = getDirectUriLinks(userNodes).join("\n") + "\n";
    const b64 = utf8ToBase64(links);
    return new Response(b64, {
      headers: buildSubscriptionHeaders("私有极速网关", "sub.txt", "text/plain; charset=utf-8", { "Vary": "User-Agent" })
    });
  }

  // 3b. Shadowrocket (小火箭) 专属原生 proxies YAML 订阅源（含 Hy2 跳跃 + dialer-proxy 链式中转，不覆写本地规则）
  if (path === "/shadowrocket.yaml") {
    scheduleRecord();
    const poolStats = await computeRelayPoolStats(portalKv, runtimeCfg);
    const srYaml = generateShadowrocketYaml(userNodes, poolStats);
    return new Response(srYaml, {
      headers: buildSubscriptionHeaders("私有极速网关", "shadowrocket.yaml", "text/yaml; charset=utf-8")
    });
  }

  // 4. Sing-box 订阅源 (JSON)
  if (path === "/sing-box.json") {
    scheduleRecord();
    const poolStats = await computeRelayPoolStats(portalKv, runtimeCfg);
    const json = generateSingboxJson(userNodes, poolStats);
    return new Response(json, {
      headers: buildSubscriptionHeaders("私有极速网关", "sing-box.json", "application/json; charset=utf-8")
    });
  }

  // 4b. Sing-box 全局无分流接管订阅源 (JSON，前后端均锁定仅管理员身份可访问；鉴权拒绝不写 KV)
  if (path === "/sing-box-global.json") {
    if (!isAdminUser) {
      return new Response("404 Not Found", {
        status: 404,
        headers: {
          ...SECURITY_HEADERS,
          "Content-Type": "text/plain; charset=utf-8"
        }
      });
    }
    scheduleRecord();
    const poolStats = await computeRelayPoolStats(portalKv, runtimeCfg);
    const json = generateSingboxGlobalJson(userNodes, poolStats);
    return new Response(json, {
      headers: buildSubscriptionHeaders("私有网关·全局接管", "sing-box-global.json", "application/json; charset=utf-8")
    });
  }

  // 5. Clash 订阅源 (YAML)
  if (path === "/clash.yaml") {
    scheduleRecord();
    const poolStats = await computeRelayPoolStats(portalKv, runtimeCfg);
    const yaml = generateClashYaml(userNodes, poolStats);
    return new Response(yaml, {
      headers: buildSubscriptionHeaders("私有极速网关", "clash.yaml", "application/yaml; charset=utf-8")
    });
  }

  // 6. 控制台 UI（已通过 HttpOnly Cookie 鉴权）
  scheduleRecord();
  const poolStats = await computeRelayPoolStats(portalKv, runtimeCfg);
  const html = renderHtml(token, url.origin, request, runtimeCfg, poolStats);
  return new Response(html, {
    headers: {
      ...HTML_SECURITY_HEADERS,
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-cache, no-store, must-revalidate"
    }
  });
}
"""


def get_cf_auth_headers() -> dict:
    token = get_secret("CF_API_TOKEN")
    key = get_secret("CF_API_KEY")
    email = get_secret("CF_API_EMAIL")
    if token:
        return {
            "Authorization": f"Bearer {token}",
            "User-Agent": "Sharizilla-NatNet/1.0",
        }
    if key and email:
        return {
            "X-Auth-Email": email,
            "X-Auth-Key": key,
            "User-Agent": "Sharizilla-NatNet/1.0",
        }
    raise RuntimeError("缺少 Cloudflare 凭据，请在 .env 中配置 CF_API_TOKEN")


def get_portal_config(auto_provision: bool = True) -> dict:
    """Resolve and optionally auto-provision Cloudflare Account ID, Zone ID, and KV Namespace ID."""
    root_domain = get_secret("CF_PORTAL_ROOT_DOMAIN").strip().lstrip(".")
    if not root_domain:
        raise RuntimeError("缺少 CF_PORTAL_ROOT_DOMAIN，请在 .env 中配置你的托管主域名 (如 example.com)")
    custom_hostname = get_secret("CF_PORTAL_HOSTNAME", f"sub.{root_domain}").strip()
    script_name = get_secret("CF_PORTAL_SCRIPT_NAME", "sub-portal").strip() or "sub-portal"

    raw_ips = get_secret("CF_PORTAL_DIRECT_IPS", "").strip()
    portal_direct_ips = [x.strip() for x in raw_ips.split(",") if x.strip()] or list(DEFAULT_PORTAL_DIRECT_IPS)

    account_id = get_secret("CF_ACCOUNT_ID")
    zone_id = get_secret("CF_ZONE_ID")
    kv_id = get_secret("CF_PORTAL_KV_ID")

    env_updates = {}
    if (not account_id or not zone_id) and auto_provision:
        account_id, zone_id, root_domain = resolve_zone_and_account(root_domain)
        env_updates["CF_ACCOUNT_ID"] = account_id
        env_updates["CF_ZONE_ID"] = zone_id

    if not kv_id and auto_provision and account_id:
        kv_id = ensure_kv_namespace(account_id, "PORTAL_KV")
        env_updates["CF_PORTAL_KV_ID"] = kv_id
        print(f"  - 已自动就绪 Cloudflare KV 命名空间 PORTAL_KV ({kv_id})")

    if env_updates:
        upsert_env_vars(env_updates)

    return {
        "account_id": account_id,
        "zone_id": zone_id,
        "kv_id": kv_id,
        "script_name": script_name,
        "root_domain": root_domain,
        "custom_hostname": custom_hostname,
        "portal_direct_ips": portal_direct_ips,
    }


def load_registry(registry_path: str = None) -> dict:
    path = registry_path or get_registry_path()
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    return {
        "admin_key": get_secret("PORTAL_ADMIN_KEY"),
        "whitelist": dict(DEFAULT_WHITELIST_MAP),
        "vms": {},
        "nodes": [],
    }


MAX_WORKER_SECRET_BYTES = 4500
MAX_WORKER_SECRET_CHUNKS = 24


def _pack_secret_bindings(
    base_name: str,
    compact_json: str,
    max_chunk_bytes: int = MAX_WORKER_SECRET_BYTES,
    max_chunks: int = MAX_WORKER_SECRET_CHUNKS,
) -> tuple[list[dict], bool]:
    """Pack JSON into one secret_text if <=4.5KB, or UTF-8 safe indexed chunks (<base_name>_0..N)."""
    if len(compact_json.encode("utf-8")) <= max_chunk_bytes:
        return [{"type": "secret_text", "name": base_name, "text": compact_json}], True

    chunks = []
    buf = []
    buf_bytes = 0
    for ch in compact_json:
        ch_bytes = len(ch.encode("utf-8"))
        if buf and buf_bytes + ch_bytes > max_chunk_bytes:
            chunks.append("".join(buf))
            buf = [ch]
            buf_bytes = ch_bytes
        else:
            buf.append(ch)
            buf_bytes += ch_bytes
    if buf:
        chunks.append("".join(buf))

    if len(chunks) > max_chunks:
        return [], False
    bindings = [
        {"type": "secret_text", "name": f"{base_name}_{idx}", "text": chunk}
        for idx, chunk in enumerate(chunks)
    ]
    return bindings, True


def build_worker_code(
    nodes: list,
    whitelist_map: dict,
    admin_key: str,
    accounts_map: dict = None,
    vms_meta: dict = None,
    relay_pools_meta: dict = None,
    report_secret: str = "",
    externalize_secrets: bool = False,
    use_wl_secret: bool = None,
    use_nodes_secret: bool = None,
    use_accounts_secret: bool = None,
    use_vms_meta_secret: bool = None,
    use_relay_pools_meta_secret: bool = None,
    root_domain: str = None,
    custom_hostname: str = None,
    portal_direct_ips: list = None,
) -> str:
    accounts_map = accounts_map or {}
    vms_meta = vms_meta or {}
    relay_pools_meta = relay_pools_meta or {}
    raw_ips = get_secret("CF_PORTAL_DIRECT_IPS", "").strip()
    eff_direct_ips = portal_direct_ips or ([x.strip() for x in raw_ips.split(",") if x.strip()] or list(DEFAULT_PORTAL_DIRECT_IPS))
    eff_root = (root_domain or get_secret("CF_PORTAL_ROOT_DOMAIN") or "example.com").strip().lstrip(".")
    eff_host = (custom_hostname or get_secret("CF_PORTAL_HOSTNAME") or f"sub.{eff_root}").strip()

    if externalize_secrets:
        wl_compact = json.dumps(whitelist_map, ensure_ascii=False, separators=(",", ":"))
        nodes_compact = json.dumps(nodes, ensure_ascii=False, separators=(",", ":"))
        acc_compact = json.dumps(accounts_map, ensure_ascii=False, separators=(",", ":"))
        vms_compact = json.dumps(vms_meta, ensure_ascii=False, separators=(",", ":"))
        pools_compact = json.dumps(relay_pools_meta, ensure_ascii=False, separators=(",", ":"))
        if use_wl_secret is None:
            _, use_wl_secret = _pack_secret_bindings("WHITELIST_JSON", wl_compact)
        if use_nodes_secret is None:
            _, use_nodes_secret = _pack_secret_bindings("NODES_JSON", nodes_compact)
        if use_accounts_secret is None:
            _, use_accounts_secret = _pack_secret_bindings("ACCOUNTS_JSON", acc_compact)
        if use_vms_meta_secret is None:
            _, use_vms_meta_secret = _pack_secret_bindings("VMS_META_JSON", vms_compact)
        if use_relay_pools_meta_secret is None:
            _, use_relay_pools_meta_secret = _pack_secret_bindings("RELAY_POOLS_META_JSON", pools_compact)
        wl_json = "{}" if use_wl_secret else json.dumps(whitelist_map, ensure_ascii=False, indent=2)
        ak_json = '""'
        rs_json = '""'
        nodes_json = "[]" if use_nodes_secret else json.dumps(nodes, ensure_ascii=False, indent=2)
        acc_json = "{}" if use_accounts_secret else json.dumps(accounts_map, ensure_ascii=False, indent=2)
        vms_json = "{}" if use_vms_meta_secret else json.dumps(vms_meta, ensure_ascii=False, indent=2)
        pools_json = "{}" if use_relay_pools_meta_secret else json.dumps(relay_pools_meta, ensure_ascii=False, indent=2)
    else:
        wl_json = json.dumps(whitelist_map, ensure_ascii=False, indent=2)
        ak_json = json.dumps(admin_key, ensure_ascii=False)
        rs_json = json.dumps(report_secret or "", ensure_ascii=False)
        nodes_json = json.dumps(nodes, ensure_ascii=False, indent=2)
        acc_json = json.dumps(accounts_map, ensure_ascii=False, indent=2)
        vms_json = json.dumps(vms_meta, ensure_ascii=False, indent=2)
        pools_json = json.dumps(relay_pools_meta, ensure_ascii=False, indent=2)

    code = WORKER_JS_TEMPLATE.replace("__WHITELIST_JSON__", wl_json)
    code = code.replace("__ADMIN_KEY_JSON__", ak_json)
    code = code.replace("__REPORT_SECRET_JSON__", rs_json)
    code = code.replace("__NODES_JSON__", nodes_json)
    code = code.replace("__ACCOUNTS_JSON__", acc_json)
    code = code.replace("__VMS_META_JSON__", vms_json)
    code = code.replace("__RELAY_POOLS_META_JSON__", pools_json)
    code = code.replace("__PORTAL_DIRECT_IPS_JSON__", json.dumps(eff_direct_ips, ensure_ascii=False))
    code = code.replace("__ROOT_DOMAIN__", eff_root)
    code = code.replace("__CUSTOM_HOSTNAME__", eff_host)
    return code


def _build_vms_meta_from_registry(reg: dict) -> dict:
    meta = {}
    for full_id, info in (reg.get("vms") or {}).items():
        short_id = str(full_id)[:8]
        meta[short_id] = {
            "label": info.get("label") or short_id,
            "full_id": full_id,
            "region": info.get("region") or "",
        }
    return meta


def _build_relay_pools_meta_from_registry(reg: dict) -> dict:
    pools_meta = {}
    for pid, pcfg in (reg.get("relay_pools") or {}).items():
        entry_vm_id = str(pcfg.get("entry_vm_id") or "")
        exits_meta = {}
        for ex in (pcfg.get("exits") or []):
            ek = str(ex.get("key") or "").strip()
            if ek:
                exits_meta[ek] = {
                    "title": ex.get("title") or ek,
                    "region": ex.get("region") or "",
                }
        pools_meta[pid] = {
            "label": pcfg.get("label") or "落地IP",
            "group": pcfg.get("group") or "🌐 落地IP",
            "entry_short_id": entry_vm_id[:8],
            "quota_gb": float(pcfg.get("quota_gb") or 100),
            "reset_day": int(pcfg.get("reset_day") or 1),
            "offset_bytes": int(pcfg.get("offset_bytes") or 0),
            "exits": exits_meta,
        }
    return pools_meta


def _build_portal_qr_payloads(token: str, hostname: str) -> list[tuple[str, str]]:
    enc_tk = urllib.parse.quote(str(token), safe="")
    origin = f"https://{hostname}"
    singbox_url = f"{origin}/sing-box.json?token={enc_tk}"
    singbox_global_url = f"{origin}/sing-box-global.json?token={enc_tk}"
    clash_url = f"{origin}/clash.yaml?token={enc_tk}"
    shadowrocket_url = f"{origin}/shadowrocket.yaml?token={enc_tk}"
    raw_sub_url = f"{origin}/sub.txt?token={enc_tk}"
    sr_b64 = base64.urlsafe_b64encode(shadowrocket_url.encode("utf-8")).decode("ascii").rstrip("=")
    return [
        ("sing-box.json URL", singbox_url),
        ("sing-box Deep Link", f"sing-box://import-remote-profile?url={urllib.parse.quote(singbox_url, safe='')}#{urllib.parse.quote('私有极速网关', safe='')}"),
        ("sing-box-global.json URL", singbox_global_url),
        ("sing-box-global Deep Link", f"sing-box://import-remote-profile?url={urllib.parse.quote(singbox_global_url, safe='')}#{urllib.parse.quote('私有网关·全局接管', safe='')}"),
        ("clash.yaml URL", clash_url),
        ("clash Deep Link", f"clash://install-config?url={urllib.parse.quote(clash_url, safe='')}&name={urllib.parse.quote('私有极速网关', safe='')}"),
        ("shadowrocket.yaml URL", shadowrocket_url),
        ("shadowrocket Deep Link", f"shadowrocket://add/sub://{sr_b64}?remark={urllib.parse.quote('私有极速网关', safe='')}"),
        ("sub.txt URL", raw_sub_url),
    ]


def update_portal(
    nodes: list = None,
    whitelist_map: dict = None,
    admin_key: str = None,
    accounts_map: dict = None,
    vms_meta: dict = None,
    relay_pools_meta: dict = None,
    report_secret: str = None,
    registry_path: str = None,
    bind_domain: bool = True,
) -> bool:
    headers_base = get_cf_auth_headers()
    pcfg = get_portal_config(auto_provision=True)
    account_id = pcfg["account_id"]
    zone_id = pcfg["zone_id"]
    kv_id = pcfg["kv_id"]
    script_name = pcfg["script_name"]
    root_domain = pcfg["root_domain"]
    custom_hostname = pcfg["custom_hostname"]
    portal_direct_ips = pcfg["portal_direct_ips"]

    reg = load_registry(registry_path)
    if nodes is None:
        nodes = reg.get("nodes", [])
    if whitelist_map is None:
        whitelist_map = reg.get("whitelist", DEFAULT_WHITELIST_MAP)
    if admin_key is None:
        admin_key = reg.get("admin_key") or get_secret("PORTAL_ADMIN_KEY")
    if accounts_map is None:
        accounts_map = reg.get("accounts", {})
    if vms_meta is None:
        vms_meta = _build_vms_meta_from_registry(reg)
    if relay_pools_meta is None:
        relay_pools_meta = _build_relay_pools_meta_from_registry(reg)
    if report_secret is None:
        report_secret = get_secret("PORTAL_REPORT_SECRET")
    if not admin_key:
        raise RuntimeError("缺少 PORTAL_ADMIN_KEY，请先运行 `python natnet.py init` 自动生成或在 .env 中配置")

    max_qr_bytes = 287
    for tk in whitelist_map:
        payloads = _build_portal_qr_payloads(tk, custom_hostname)
        worst_label, worst_payload = max(payloads, key=lambda item: len(item[1].encode("utf-8")))
        worst_bytes = len(worst_payload.encode("utf-8"))
        tk_masked = (tk[:4] + "****" + tk[-2:]) if len(tk) > 6 else "***"
        if worst_bytes > max_qr_bytes:
            over_items = [
                f"{lbl}={len(pl.encode('utf-8'))}B"
                for lbl, pl in payloads
                if len(pl.encode("utf-8")) > max_qr_bytes
            ]
            print(f"[Warning] Token {tk_masked} 超出离线二维码 V12 容量上限 ({max_qr_bytes}B: {', '.join(over_items)})，建议缩短域名或 Token 长度")

    wl_compact = json.dumps(whitelist_map, ensure_ascii=False, separators=(",", ":"))
    nodes_compact = json.dumps(nodes, ensure_ascii=False, separators=(",", ":"))
    acc_compact = json.dumps(accounts_map, ensure_ascii=False, separators=(",", ":"))
    vms_compact = json.dumps(vms_meta, ensure_ascii=False, separators=(",", ":"))
    pools_compact = json.dumps(relay_pools_meta, ensure_ascii=False, separators=(",", ":"))

    wl_bindings, use_wl_secret = _pack_secret_bindings("WHITELIST_JSON", wl_compact)
    nodes_bindings, use_nodes_secret = _pack_secret_bindings("NODES_JSON", nodes_compact)
    acc_bindings, use_accounts_secret = _pack_secret_bindings("ACCOUNTS_JSON", acc_compact)
    vms_bindings, use_vms_meta_secret = _pack_secret_bindings("VMS_META_JSON", vms_compact)
    pools_bindings, use_relay_pools_meta_secret = _pack_secret_bindings("RELAY_POOLS_META_JSON", pools_compact)

    worker_code = build_worker_code(
        nodes=nodes,
        whitelist_map=whitelist_map,
        admin_key=admin_key,
        accounts_map=accounts_map,
        vms_meta=vms_meta,
        relay_pools_meta=relay_pools_meta,
        report_secret=report_secret,
        externalize_secrets=True,
        use_wl_secret=use_wl_secret,
        use_nodes_secret=use_nodes_secret,
        use_accounts_secret=use_accounts_secret,
        use_vms_meta_secret=use_vms_meta_secret,
        use_relay_pools_meta_secret=use_relay_pools_meta_secret,
        root_domain=root_domain,
        custom_hostname=custom_hostname,
        portal_direct_ips=portal_direct_ips,
    )

    bindings = [
        {"type": "kv_namespace", "name": "PORTAL_KV", "namespace_id": kv_id},
        {"type": "secret_text", "name": "ADMIN_KEY", "text": str(admin_key)},
        *wl_bindings,
        *nodes_bindings,
        *acc_bindings,
        *vms_bindings,
        *pools_bindings,
    ]
    if report_secret:
        bindings.append({"type": "secret_text", "name": "REPORT_SECRET", "text": str(report_secret)})

    boundary = "----FormBoundary" + uuid.uuid4().hex
    metadata = {
        "main_module": "worker.js",
        "compatibility_date": "2026-11-01",
        "bindings": bindings,
        "keep_bindings": [],
    }

    lines = [
        f"--{boundary}",
        'Content-Disposition: form-data; name="metadata"',
        "Content-Type: application/json",
        "",
        json.dumps(metadata),
        f"--{boundary}",
        'Content-Disposition: form-data; name="worker.js"; filename="worker.js"',
        "Content-Type: application/javascript+module",
        "",
        worker_code,
        f"--{boundary}--",
        "",
    ]
    payload = "\r\n".join(lines).encode("utf-8")

    headers = dict(headers_base)
    headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
    upload_url = f"https://api.cloudflare.com/client/v4/accounts/{account_id}/workers/scripts/{script_name}"

    try:
        status, _, _, raw = http_request_with_fallback(
            upload_url,
            method="PUT",
            headers=headers,
            data=payload,
            timeout=30,
            channel_cache=_PROXY_STATE,
            err_prefix="上传 Worker 失败",
        )
    except Exception as e:
        print(f"[Error] {e}")
        return False

    if status >= 400:
        print(f"[Error] Cloudflare API 返回 HTTP {status}: {raw.decode('utf-8', errors='replace')}")
        return False

    resp_data = json.loads(raw.decode("utf-8"))
    if resp_data.get("success"):
        desired_secrets = {b["name"] for b in bindings if b.get("type") == "secret_text"}
        secrets_url = f"{upload_url}/secrets"
        try:
            s_status, _, _, s_raw = http_request_with_fallback(
                secrets_url,
                method="GET",
                headers=get_cf_auth_headers(),
                timeout=20,
                channel_cache=_PROXY_STATE,
                err_prefix="查询 Worker Secrets 失败",
            )
            if s_status < 400:
                existing_secrets = [
                    item.get("name", "")
                    for item in json.loads(s_raw.decode("utf-8")).get("result", [])
                    if item.get("name")
                ]
                managed_prefixes = ("WHITELIST_JSON", "NODES_JSON", "ACCOUNTS_JSON", "VMS_META_JSON", "RELAY_POOLS_META_JSON")
                for s_name in existing_secrets:
                    is_stale = s_name not in desired_secrets and (
                        s_name == "MANAGED_SSH_JSON"
                        or any(s_name == p or s_name.startswith(f"{p}_") for p in managed_prefixes)
                    )
                    if is_stale:
                        http_request_with_fallback(
                            f"{secrets_url}/{s_name}",
                            method="DELETE",
                            headers=get_cf_auth_headers(),
                            timeout=20,
                            channel_cache=_PROXY_STATE,
                            err_prefix=f"清理过期 Secret {s_name} 失败",
                        )
        except Exception as e:
            print(f"[Warning] 检查/清理过期 Worker Secrets 时出错（不影响主流程）: {e}")

        if bind_domain and zone_id:
            ensure_worker_custom_domain_and_lockdown(account_id, zone_id, script_name, custom_hostname)

        print(f"[OK] Cloudflare Worker ({script_name}) 已加密同步！(活跃节点: {len(nodes)}, 独立账号: {len(accounts_map)})")
        print(f"  -> 订阅门户主页: https://{custom_hostname}")
        print(f"  -> 审计管理后台: https://{custom_hostname}/admin (密钥见 .env PORTAL_ADMIN_KEY)")
        return True

    print(f"[Error] 更新失败: {resp_data}")
    return False


if __name__ == "__main__":
    ok = update_portal()
    sys.exit(0 if ok else 1)

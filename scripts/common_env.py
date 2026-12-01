#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Shared environment loader, secret manager, and resilient HTTP client for Sharizilla-NatNet.
Strictly loads configuration from project-local `.env` (or explicit `NATNET_ENV_FILE`) and OS environment,
with zero hardcoded personal credentials or external home-directory secret leaks.
"""

import os
import subprocess
import urllib.error
import urllib.request

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_ENV_FILE = os.path.join(PROJECT_ROOT, ".env")
DEFAULT_REGISTRY_FILE = os.path.join(PROJECT_ROOT, "nodes_registry.json")

# Common local proxy ports for resilient CLI fallback when running behind TUN / local clients
DEFAULT_PROXY_PORTS = (2080, 7897, 10808, 7890, 6789)

# Clean alias mapping
SECRET_ALIASES = {
    "CF_PORTAL_ROOT_DOMAIN": ("CF_PORTAL_ROOT_DOMAIN", "CF_DOMAIN"),
}


def get_env_file_path() -> str:
    return os.environ.get("NATNET_ENV_FILE") or DEFAULT_ENV_FILE


def get_registry_path() -> str:
    return os.environ.get("NATNET_REGISTRY_FILE") or DEFAULT_REGISTRY_FILE


def harden_file_permissions(path: str) -> None:
    """Restrict sensitive local files (.env, nodes_registry.json) to current owner only."""
    if not os.path.exists(path):
        return
    if os.name == "nt":
        user = os.environ.get("USERNAME")
        if user:
            try:
                subprocess.run(
                    ["icacls", path, "/inheritance:r", "/grant:r", f"{user}:F"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
            except Exception:
                pass
    else:
        try:
            os.chmod(path, 0o600)
        except Exception:
            pass


def load_secrets(env_file: str = None) -> dict:
    """Load KEY=VALUE pairs from local .env into os.environ without overwriting existing env vars."""
    target = env_file or get_env_file_path()
    loaded = {}
    if not os.path.exists(target):
        return loaded
    with open(target, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
                v = v[1:-1]
            if k:
                loaded[k] = v
                os.environ.setdefault(k, v)
    return loaded


def get_secret(name: str, default: str = "") -> str:
    """Read a configuration/secret key from OS environment or project .env (supporting aliases)."""
    load_secrets()
    candidates = SECRET_ALIASES.get(name, (name,))
    for key in candidates:
        val = os.environ.get(key)
        if val is not None and str(val).strip() != "":
            return str(val).strip()
    return default


def upsert_env_vars(updates: dict, env_file: str = None) -> str:
    """Atomically update or append KEY=VALUE entries in .env while preserving comments and order."""
    target = env_file or get_env_file_path()
    existing_lines = []
    if os.path.exists(target):
        with open(target, "r", encoding="utf-8") as f:
            existing_lines = f.read().splitlines()

    remaining = {k: str(v) for k, v in updates.items() if v is not None}
    out_lines = []
    for line in existing_lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            k = stripped.split("=", 1)[0].strip()
            if k in remaining:
                out_lines.append(f"{k}={remaining.pop(k)}")
                continue
        out_lines.append(line)

    if remaining:
        if out_lines and out_lines[-1].strip() != "":
            out_lines.append("")
        for k, v in remaining.items():
            out_lines.append(f"{k}={v}")

    tmp_path = f"{target}.tmp.{os.getpid()}"
    with open(tmp_path, "w", encoding="utf-8") as f:
        f.write("\n".join(out_lines) + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, target)
    harden_file_permissions(target)

    for k, v in updates.items():
        if v is not None:
            os.environ[k] = str(v)
    return target


def iter_proxy_channels(preferred_label: str = None, include_env: bool = False):
    """Yield ordered (label, requests_proxies, urllib_proxies, is_direct, trust_env) attempts."""
    channels = [("direct", None, {}, True, False)]
    for port in DEFAULT_PROXY_PORTS:
        proxy_url = f"http://127.0.0.1:{port}"
        pmap = {"http": proxy_url, "https": proxy_url}
        channels.append((f"127.0.0.1:{port}", pmap, dict(pmap), False, False))
    if include_env:
        channels.append(("env", None, {}, False, True))
    if preferred_label:
        channels.sort(key=lambda item: 0 if item[0] == preferred_label else 1)
    return channels


def http_request_with_fallback(
    url: str,
    method: str = "GET",
    headers: dict = None,
    data: bytes = None,
    timeout: int = 15,
    direct_timeout: int = 6,
    include_env: bool = False,
    channel_cache: dict = None,
    err_prefix: str = "HTTP 请求失败",
):
    """Execute an HTTP request across direct and local proxy channels with 502/503/504 fallback."""
    try:
        import requests
    except ImportError:
        requests = None

    preferred = channel_cache.get("preferred") if isinstance(channel_cache, dict) else None
    errors = []

    for label, req_proxies, urllib_proxies, is_direct, trust_env in iter_proxy_channels(
        preferred_label=preferred, include_env=include_env
    ):
        req_timeout = min(timeout, direct_timeout) if is_direct else timeout
        try:
            if requests is not None:
                with requests.Session() as sess:
                    sess.trust_env = trust_env
                    resp = sess.request(
                        method,
                        url,
                        data=data,
                        headers=headers,
                        proxies=req_proxies,
                        timeout=req_timeout,
                    )
                if resp.status_code in (502, 503, 504):
                    errors.append(f"{label}: HTTP {resp.status_code}")
                    continue
                if isinstance(channel_cache, dict):
                    channel_cache["preferred"] = label
                return resp.status_code, resp.reason, dict(resp.headers), resp.content
            else:
                if trust_env:
                    opener = urllib.request.build_opener()
                else:
                    opener = urllib.request.build_opener(urllib.request.ProxyHandler(urllib_proxies))
                req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
                with opener.open(req, timeout=req_timeout) as resp:
                    if isinstance(channel_cache, dict):
                        channel_cache["preferred"] = label
                    return resp.status, getattr(resp, "reason", ""), dict(resp.headers), resp.read()
        except urllib.error.HTTPError as he:
            if he.code in (502, 503, 504):
                errors.append(f"{label}: HTTP {he.code}")
                continue
            if isinstance(channel_cache, dict):
                channel_cache["preferred"] = label
            return he.code, getattr(he, "reason", ""), dict(he.headers or {}), he.read()
        except Exception as exc:
            errors.append(f"{label}: {exc}")

    raise RuntimeError(f"{err_prefix}: {'; '.join(errors)}")

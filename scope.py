"""Fail-closed Target Scope & Rate Policy for Frugal V1 (stdlib-only).

Enforces strict target authorization before any network-capable scanner,
sandboxed container, or probe executes. If `scope.json` is missing, malformed,
or has no allowlisted targets, validation ALWAYS fails closed.

Blocked CIDRs (link-local, cloud metadata 169.254.0.0/16, fe80::/10, 0.0.0.0/8)
are rejected unconditionally even if an allowlist overlaps them.
"""
from __future__ import annotations

import ipaddress
import json
import socket
import time
from pathlib import Path
from urllib.parse import urlparse

import config

DEFAULT_BLOCKED_CIDRS: tuple[str, ...] = (
    "169.254.0.0/16",
    "fe80::/10",
    "0.0.0.0/8",
)

DEFAULT_MAX_RPS = 5.0
DEFAULT_MAX_CONCURRENCY = 2
DEFAULT_MAX_DURATION_S = 60


def utc_now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def default_policy() -> dict:
    return {
        "allowlisted_hosts": [],
        "allowlisted_cidrs": [],
        "allowlisted_urls": [],
        "allowlisted_paths": [],
        "allowlisted_repos": [],
        "blocked_cidrs": list(DEFAULT_BLOCKED_CIDRS),
        "max_rps": DEFAULT_MAX_RPS,
        "max_concurrency": DEFAULT_MAX_CONCURRENCY,
        "max_duration_s": DEFAULT_MAX_DURATION_S,
        "updated_at": utc_now_iso(),
    }


def validate_policy(policy: dict) -> list[str]:
    """Return a list of schema/value errors; empty list means valid."""
    errors: list[str] = []
    if not isinstance(policy, dict):
        return ["Policy must be a JSON object."]

    for key in (
        "allowlisted_hosts",
        "allowlisted_cidrs",
        "allowlisted_urls",
        "allowlisted_paths",
        "allowlisted_repos",
        "blocked_cidrs",
    ):
        val = policy.get(key, [])
        if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
            errors.append(f"'{key}' must be a list of strings.")

    home_resolved = Path.home().resolve()
    for raw_path in policy.get("allowlisted_paths", []):
        p = Path(raw_path).expanduser().resolve()
        if str(p) == "/" or p == home_resolved:
            errors.append(
                f"Invalid path in allowlisted_paths ('{raw_path}'): refusing root or entire home directory."
            )

    for key in ("allowlisted_cidrs", "blocked_cidrs"):
        for raw in policy.get(key, []):
            try:
                ipaddress.ip_network(raw, strict=False)
            except ValueError as exc:
                errors.append(f"Invalid CIDR in {key} ('{raw}'): {exc}")

    for raw_url in policy.get("allowlisted_urls", []):
        parsed = urlparse(raw_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            errors.append(f"Invalid URL in allowlisted_urls ('{raw_url}'): must be http:// or https:// with a host.")

    for num_key, min_val in (("max_rps", 0.1), ("max_concurrency", 1), ("max_duration_s", 1)):
        val = policy.get(num_key)
        if not isinstance(val, (int, float)) or val < min_val:
            errors.append(f"'{num_key}' must be a number >= {min_val}.")

    return errors


def load_scope(scope_path: Path = config.SCOPE_FILE) -> dict | None:
    if not scope_path.exists():
        return None
    try:
        data = json.loads(scope_path.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    return data


def save_scope(policy: dict, scope_path: Path = config.SCOPE_FILE) -> Path:
    normalized = default_policy()
    normalized.update(policy)
    # Auto-normalize bare hostnames to https://<host> alongside <host>
    # (keeping plain http://<host> blocked unless explicitly allowlisted)
    hosts = [h.strip().lower() for h in (normalized.get("allowlisted_hosts") or []) if isinstance(h, str) and h.strip()]
    urls = [u.strip() for u in (normalized.get("allowlisted_urls") or []) if isinstance(u, str) and u.strip()]
    for h in hosts:
        if _parse_ip(h) is None and "://" not in h:
            https_url = f"https://{h}"
            if https_url not in urls:
                urls.append(https_url)
    normalized["allowlisted_hosts"] = hosts
    normalized["allowlisted_urls"] = urls

    norm_paths: list[str] = []
    for raw_p in (normalized.get("allowlisted_paths") or []):
        if isinstance(raw_p, str) and raw_p.strip():
            resolved_p = str(Path(raw_p.strip()).expanduser().resolve())
            if resolved_p not in norm_paths:
                norm_paths.append(resolved_p)
    normalized["allowlisted_paths"] = norm_paths

    norm_repos: list[str] = []
    for raw_r in (normalized.get("allowlisted_repos") or []):
        if isinstance(raw_r, str) and raw_r.strip():
            cleaned_r = raw_r.strip()
            if cleaned_r not in norm_repos:
                norm_repos.append(cleaned_r)
    normalized["allowlisted_repos"] = norm_repos

    # Ensure mandatory blocked CIDRs are always present
    blocked = list(normalized.get("blocked_cidrs") or [])
    for mandatory in DEFAULT_BLOCKED_CIDRS:
        if mandatory not in blocked:
            blocked.append(mandatory)
    normalized["blocked_cidrs"] = blocked
    normalized["updated_at"] = utc_now_iso()

    errors = validate_policy(normalized)
    if errors:
        raise ValueError("Invalid scope policy: " + "; ".join(errors))

    scope_path.parent.mkdir(parents=True, exist_ok=True)
    scope_path.write_text(json.dumps(normalized, indent=2) + "\n")
    return scope_path


def _parse_ip(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    cleaned = raw.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        return None


def _extract_host_and_url(target: str) -> tuple[str | None, str | None]:
    raw = target.strip()
    if not raw:
        return None, None
    if raw.startswith(("http://", "https://")):
        parsed = urlparse(raw)
        return (parsed.hostname.lower() if parsed.hostname else None), raw
    # Handle IPv6 literal with or without brackets, or host:port
    if _parse_ip(raw) is not None:
        return raw.strip("[]").lower(), None
    if raw.startswith("[") and "]" in raw:
        host_part = raw[1 : raw.index("]")]
        return host_part.lower(), None
    if ":" in raw and raw.count(":") == 1:
        host_part, _port = raw.split(":", 1)
        return host_part.lower(), None
    return raw.lower(), None


def _parse_networks(cidrs: list[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets = []
    for c in cidrs:
        try:
            nets.append(ipaddress.ip_network(c, strict=False))
        except ValueError:
            continue
    return nets


def _resolve_hostname_ips(host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Best-effort DNS lookup for blocked-CIDR and CIDR-allowlist checks."""
    ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return ips
    seen: set[str] = set()
    for info in infos:
        addr = info[4][0]
        if addr in seen:
            continue
        seen.add(addr)
        parsed = _parse_ip(addr)
        if parsed is not None:
            ips.append(parsed)
    return ips


def _url_matches_allowlist(target_url: str, allowed_url: str) -> bool:
    t = urlparse(target_url)
    a = urlparse(allowed_url)
    if t.scheme.lower() != a.scheme.lower():
        return False
    if (t.hostname or "").lower() != (a.hostname or "").lower():
        return False
    t_port = t.port or (443 if t.scheme.lower() == "https" else 80)
    a_port = a.port or (443 if a.scheme.lower() == "https" else 80)
    if t_port != a_port:
        return False
    a_path = (a.path or "/").rstrip("/")
    t_path = (t.path or "/").rstrip("/")
    if not a_path:
        return True
    return t_path == a_path or t_path.startswith(a_path + "/")


def validate_target(
    target: str,
    policy: dict | None = None,
    *,
    scope_path: Path = config.SCOPE_FILE,
    resolve_dns: bool = True,
) -> tuple[bool, str]:
    """Validate whether `target` (URL, hostname, or IP) is authorized by scope.

    Always fails closed when scope is missing, malformed, or empty, and always
    rejects blocked CIDRs (including cloud metadata 169.254.0.0/16).
    """
    if not isinstance(target, str) or not target.strip():
        return False, "Target must be a non-empty host, IP, or URL."

    active_policy = policy if policy is not None else load_scope(scope_path)
    if active_policy is None:
        return (
            False,
            f"No authorized target scope configured (missing or unreadable {scope_path.name}). "
            "Run `frugal target set ...` first.",
        )

    hosts = [h.strip().lower() for h in active_policy.get("allowlisted_hosts", []) if isinstance(h, str) and h.strip()]
    cidrs = [c.strip() for c in active_policy.get("allowlisted_cidrs", []) if isinstance(c, str) and c.strip()]
    urls = [u.strip() for u in active_policy.get("allowlisted_urls", []) if isinstance(u, str) and u.strip()]

    if not (hosts or cidrs or urls):
        return (
            False,
            "Authorized target scope has empty allowlists (fail-closed). "
            "Add a host, CIDR, or URL with `frugal target set ...`.",
        )

    host, url = _extract_host_and_url(target)
    if not host:
        return False, f"Could not parse host from target '{target}'."

    blocked_raw = list(DEFAULT_BLOCKED_CIDRS) + [
        c for c in active_policy.get("blocked_cidrs", []) if isinstance(c, str) and c not in DEFAULT_BLOCKED_CIDRS
    ]
    blocked_nets = _parse_networks(blocked_raw)
    allowed_nets = _parse_networks(cidrs)

    ip_obj = _parse_ip(host)
    candidate_ips = [ip_obj] if ip_obj is not None else (_resolve_hostname_ips(host) if resolve_dns else [])

    # 1. Unconditional blocked CIDR check (takes precedence over all allowlists)
    for ip in candidate_ips:
        for net in blocked_nets:
            if ip.version == net.version and ip in net:
                return False, f"Target '{target}' ({ip}) is explicitly blocked by CIDR {net}."

    # 2. URL allowlist check
    if url is not None:
        for allowed_url in urls:
            if _url_matches_allowlist(url, allowed_url):
                return True, f"Allowed by allowlisted URL '{allowed_url}'."

    # 3. Exact host allowlist check (plain http:// requires explicit URL or CIDR allowlist)
    if host in hosts and (url is None or url.lower().startswith("https://")):
        return True, f"Allowed by allowlisted host '{host}'."

    # 4. CIDR allowlist check (direct IP or all resolved IPs within allowed CIDRs)
    if ip_obj is not None:
        for net in allowed_nets:
            if ip_obj.version == net.version and ip_obj in net:
                return True, f"Allowed by allowlisted CIDR '{net}'."
    elif candidate_ips and allowed_nets:
        if all(any(ip.version == net.version and ip in net for net in allowed_nets) for ip in candidate_ips):
            return True, f"Allowed: all resolved IPs for '{host}' match allowlisted CIDRs."

    return False, f"Target '{target}' is not in the authorized scope allowlist."


def validate_path(
    target_path: str,
    *,
    policy: dict | None = None,
    scope_path: Path = config.SCOPE_FILE,
) -> tuple[bool, str]:
    """Fail-closed check authorizing local codebase paths for static/repo scans.

    Allows paths equal to or inside an entry in `allowlisted_paths`, or inside
    `config.ROOT` (self-audit). Rejects missing paths and unallowlisted dirs.
    """
    raw = (target_path or "").strip()
    if not raw:
        return False, "Empty target path."
    resolved = Path(raw).expanduser().resolve()
    if not resolved.exists():
        return False, f"Path '{resolved}' does not exist."

    # Always allow scanning Frugal's own repo root for self-audit
    frugal_root = config.ROOT.resolve()
    try:
        resolved.relative_to(frugal_root)
        return True, f"Allowed (Frugal repository self-audit: {frugal_root})."
    except ValueError:
        pass

    active_policy = policy if policy is not None else load_scope(scope_path)
    if active_policy is None:
        return False, f"No authorized target scope configured (missing {scope_path.name})."

    for allowed_raw in active_policy.get("allowlisted_paths") or []:
        if not isinstance(allowed_raw, str) or not allowed_raw.strip():
            continue
        allowed_path = Path(allowed_raw.strip()).expanduser().resolve()
        try:
            resolved.relative_to(allowed_path)
            return True, f"Allowed by allowlisted path '{allowed_path}'."
        except ValueError:
            continue

    return False, f"Path '{resolved}' is not in allowlisted_paths."

"""Strict allowlist-style scope checks for hostnames and HTTP(S) URLs."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Iterable, List, Optional
from urllib.parse import urlparse


@dataclass
class ScopeProfile:
    """Program scope: primary domain, optional extra hosts, IP allowlist, IP mode."""

    target_domain: str = ""
    subdomain_allowlist: List[str] = field(default_factory=list)
    target_ips: List[str] = field(default_factory=list)
    ip_mode: bool = False
    extra_in_scope_hosts: List[str] = field(default_factory=list)

    @classmethod
    def from_project_dict(cls, project: dict) -> "ScopeProfile":
        return cls(
            target_domain=(project.get("targetDomain") or "").strip().lower(),
            subdomain_allowlist=list(project.get("subdomainList") or []),
            target_ips=list(project.get("targetIps") or []),
            ip_mode=bool(project.get("ipMode")),
            extra_in_scope_hosts=list(project.get("scopeExtraHosts") or []),
        )


def _normalize_host(h: str) -> str:
    return h.strip().lower().rstrip(".")


def hostname_in_scope(
    hostname: str,
    profile: ScopeProfile,
) -> tuple[bool, str]:
    """
    Return (ok, reason). Fails closed if no target_domain (unless ip_mode with IPs).
    """
    host = _normalize_host(hostname)
    if not host:
        return False, "empty hostname"

    extras = {_normalize_host(x) for x in profile.extra_in_scope_hosts if x}
    if host in extras:
        return True, "extra in-scope host"

    if profile.ip_mode and profile.target_ips:
        try:
            addr = ipaddress.ip_address(host)
            allowed = []
            for raw in profile.target_ips:
                raw = raw.strip()
                if not raw:
                    continue
                if "/" in raw:
                    try:
                        net = ipaddress.ip_network(raw, strict=False)
                        if addr in net:
                            return True, "IP in scoped CIDR"
                        allowed.append(raw)
                    except ValueError:
                        continue
                else:
                    try:
                        if addr == ipaddress.ip_address(raw):
                            return True, "IP in scoped list"
                    except ValueError:
                        continue
            return False, "IP not in program scope"

        except ValueError:
            pass

    root = profile.target_domain
    if not root:
        if profile.ip_mode:
            return False, "no target domain configured"
        return False, "no target domain configured"

    root = _normalize_host(root)
    if host == root:
        return True, "apex domain"
    if host.endswith("." + root):
        return True, "subdomain of program root"

    for entry in profile.subdomain_allowlist:
        e = _normalize_host(entry)
        if not e:
            continue
        if host == e or host.endswith("." + e):
            return True, "subdomain allowlist"

    return False, f"hostname {host!r} not under in-scope roots"


_URL_SAFE = re.compile(r"^https?://", re.I)


def url_in_scope(
    url: str,
    profile: ScopeProfile,
) -> tuple[bool, str]:
    if not url or not _URL_SAFE.match(url.strip()):
        return False, "only http(s) URLs are allowed"
    try:
        parsed = urlparse(url.strip())
    except Exception:
        return False, "invalid URL"
    host = parsed.hostname
    if not host:
        return False, "URL has no host"
    return hostname_in_scope(host, profile)


def filter_urls(urls: Iterable[str], profile: ScopeProfile) -> List[str]:
    out: List[str] = []
    for u in urls:
        ok, _ = url_in_scope(u, profile)
        if ok:
            out.append(u)
    return out

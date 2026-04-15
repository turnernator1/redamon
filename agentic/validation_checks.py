"""
Non-destructive validation probes for bug bounty mode (evidence-only).

No exploit payloads — headers, status, and safe response diffs only.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import httpx

logger = logging.getLogger(__name__)


def _project_scope_dict() -> Dict[str, Any]:
    try:
        from project_settings import get_settings

        s = get_settings()
        return {
            "targetDomain": s.get("TARGET_DOMAIN", ""),
            "subdomainList": s.get("SUBDOMAIN_LIST", []),
            "targetIps": s.get("TARGET_IPS", []),
            "ipMode": s.get("IP_MODE", False),
            "scopeExtraHosts": s.get("SCOPE_EXTRA_HOSTS", []),
        }
    except Exception:
        return {}


async def run_validation_probe(
    check_type: str,
    url: str,
    *,
    header_name: Optional[str] = None,
    second_url: Optional[str] = None,
) -> str:
    """
    Run a curated validation check. check_type:
    - http_headers: GET url, return status + selected security headers (safe subset)
    - response_diff: GET two URLs and compare status/content-length (IDOR hint only)
    """
    try:
        from redamon_policy.scope import ScopeProfile, url_in_scope
    except ImportError:
        return json.dumps({"error": "redamon_policy not available"})

    raw = _project_scope_dict()
    profile = ScopeProfile(
        target_domain=raw.get("targetDomain") or "",
        subdomain_allowlist=list(raw.get("subdomainList") or []),
        target_ips=list(raw.get("targetIps") or []),
        ip_mode=bool(raw.get("ipMode")),
        extra_in_scope_hosts=list(raw.get("scopeExtraHosts") or []),
    )
    ok, reason = url_in_scope(url, profile)
    if not ok:
        return json.dumps({"allowed": False, "reason": reason, "url": url})

    if second_url:
        ok2, reason2 = url_in_scope(second_url, profile)
        if not ok2:
            return json.dumps({"allowed": False, "reason": reason2, "url": second_url})

    timeout = httpx.Timeout(15.0, connect=10.0)
    headers = {"User-Agent": "RedAmon-Validation/1.0"}

    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        if check_type == "http_headers":
            r = await client.get(url, headers=headers)
            sec = {}
            for k in (
                "content-security-policy",
                "strict-transport-security",
                "x-frame-options",
                "x-content-type-options",
                "referrer-policy",
                "permissions-policy",
            ):
                if k in r.headers:
                    sec[k] = r.headers[k]
            return json.dumps(
                {
                    "check": "http_headers",
                    "url": url,
                    "status_code": r.status_code,
                    "security_headers_present": sec,
                    "server": r.headers.get("server", ""),
                    "note": "Informational only — verify manually in program context.",
                },
                indent=2,
            )

        if check_type == "response_diff" and second_url:
            r1 = await client.get(url, headers=headers)
            r2 = await client.get(second_url, headers=headers)
            return json.dumps(
                {
                    "check": "response_diff",
                    "url_a": url,
                    "url_b": second_url,
                    "status_a": r1.status_code,
                    "status_b": r2.status_code,
                    "len_a": len(r1.content),
                    "len_b": len(r2.content),
                    "same_status": r1.status_code == r2.status_code,
                    "note": "Diff of lengths/status only — use for authz hypotheses, not proof of vulnerability.",
                },
                indent=2,
            )

    return json.dumps({"error": "unknown check_type or missing second_url"})

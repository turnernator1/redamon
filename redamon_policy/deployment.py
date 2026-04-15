"""Deployment mode: pentest (full) vs bug_bounty (safe, validation-focused)."""

from __future__ import annotations

import os
from typing import Any, Mapping, Optional

BUG_BOUNTY = "bug_bounty"
PENTEST = "pentest"


def deployment_mode(settings: Optional[Mapping[str, Any]] = None) -> str:
    """
    Effective deployment mode.

    Order: explicit settings key DEPLOYMENT_MODE, then env DEPLOYMENT_MODE, default pentest.
    """
    if settings is not None:
        v = settings.get("DEPLOYMENT_MODE")
        if isinstance(v, str) and v.strip():
            return v.strip().lower()
    env = os.environ.get("DEPLOYMENT_MODE", "").strip().lower()
    if env:
        return env
    return PENTEST


def is_bug_bounty_mode(settings: Optional[Mapping[str, Any]] = None) -> bool:
    return deployment_mode(settings) == BUG_BOUNTY


def is_pentest_mode(settings: Optional[Mapping[str, Any]] = None) -> bool:
    return deployment_mode(settings) == PENTEST

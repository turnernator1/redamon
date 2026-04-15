"""
RedAmon shared policy: scope validation, rate limiting, deployment mode.

Used by agentic, recon_orchestrator, and validation tooling.
"""

from .deployment import deployment_mode, is_bug_bounty_mode, is_pentest_mode
from .scope import ScopeProfile, hostname_in_scope, url_in_scope
from .rate_governor import RateGovernor, RateLimitConfig

__all__ = [
    "deployment_mode",
    "is_bug_bounty_mode",
    "is_pentest_mode",
    "ScopeProfile",
    "hostname_in_scope",
    "url_in_scope",
    "RateGovernor",
    "RateLimitConfig",
]

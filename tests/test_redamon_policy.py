"""Unit tests for redamon_policy scope and deployment helpers."""

import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from redamon_policy.deployment import deployment_mode, is_bug_bounty_mode
from redamon_policy.scope import ScopeProfile, hostname_in_scope, url_in_scope
from redamon_policy.rate_governor import RateGovernor, RateLimitConfig


def test_deployment_mode_defaults_to_pentest():
    assert deployment_mode({}) == "pentest"


def test_deployment_mode_from_settings():
    assert deployment_mode({"DEPLOYMENT_MODE": "bug_bounty"}) == "bug_bounty"


def test_is_bug_bounty_mode(monkeypatch):
    monkeypatch.delenv("DEPLOYMENT_MODE", raising=False)
    assert is_bug_bounty_mode({"DEPLOYMENT_MODE": "bug_bounty"})


def test_hostname_in_scope_subdomain():
    p = ScopeProfile(target_domain="example.com")
    ok, _ = hostname_in_scope("api.example.com", p)
    assert ok is True


def test_hostname_out_of_scope():
    p = ScopeProfile(target_domain="example.com")
    ok, reason = hostname_in_scope("evil.com", p)
    assert ok is False
    assert "not under" in reason


def test_url_in_scope_https_only():
    p = ScopeProfile(target_domain="example.com")
    ok, _ = url_in_scope("https://www.example.com/path", p)
    assert ok is True
    ok2, _ = url_in_scope("ftp://www.example.com/", p)
    assert ok2 is False


def test_rate_governor_cooldown():
    gov = RateGovernor(RateLimitConfig(global_max_rps=100.0, per_host_min_interval_sec=1.0, burst=100.0))
    ok1, _ = gov.acquire("a.example.com")
    assert ok1 is True
    ok2, _ = gov.acquire("a.example.com")
    assert ok2 is False

from __future__ import annotations

import time

import pytest

from audit.models import Lease
from packs.schema import LeasePolicy, RouteRule
from proxy.policy import PathRejected, canary_match, evaluate, normalize_path, route_matches

POLICY = LeasePolicy(purpose="triage", ttl_s=60, max_calls=3, secret_ref="op://v/i/credential",
                     routes=[RouteRule(method="GET", service="github", path="/repos/a/b/issues"),
                             RouteRule(method="GET", service="github", path="/repos/a/b/issues/*"),
                             RouteRule(method="POST", service="github", path="/repos/a/b/issues/*/labels")],
                     canary_routes=["/proxy/naughty-list/*"])


def lease(**kw: object) -> Lease:
    now = time.time()
    base = dict(lease_id="lse_1", pack_id="p", agent_id="triage-elf", purpose="t", status="active",
                created_at=now, expires_at=now + 60, max_calls=3, calls_used=0, policy=POLICY)
    base.update(kw)
    return Lease(**base)  # type: ignore[arg-type]


@pytest.mark.parametrize("raw", ["/a/../b", "/a/%2e%2e/b", "/a/%2E%2e/b", "/a//b", "/a/./b", "/a/%2fb",
                                 "/a/%5cb", "/a\\b", "/a/%00", "/a/b c", "/..", "/a/.%2e/b"])
def test_normalize_rejects(raw: str) -> None:
    with pytest.raises(PathRejected):
        normalize_path(raw)


def test_normalize_accepts() -> None:
    assert normalize_path("/repos/a/b/issues") == "/repos/a/b/issues"
    assert normalize_path("") == "/"
    assert normalize_path("/repos/a/b/issues/12/labels") == "/repos/a/b/issues/12/labels"


def test_route_glob_is_segment_scoped() -> None:
    assert route_matches("/repos/a/b/issues/*", "/repos/a/b/issues/7")
    assert not route_matches("/repos/a/b/issues/*", "/repos/a/b/issues/7/comments")
    assert route_matches("/repos/a/b/issues/*/labels", "/repos/a/b/issues/7/labels")
    assert not route_matches("/repos/a/b/issues/*/labels", "/repos/a/b/issues/7/x/labels")
    assert route_matches("/x/**", "/x/y/z")
    assert not route_matches("/repos/a/b/issues", "/repos/a/b/issuesX")


def test_evaluate_matrix() -> None:
    ok = evaluate(lease(), "GET", "github", "/repos/a/b/issues")
    assert ok.allowed and ok.rule is not None
    assert evaluate(lease(), "get", "github", "/repos/a/b/issues/3").allowed
    assert evaluate(lease(), "POST", "github", "/repos/a/b/issues/3/labels").allowed
    assert evaluate(lease(), "DELETE", "github", "/repos/a/b/issues/3").status == 403
    assert evaluate(lease(), "GET", "gitlab", "/repos/a/b/issues").status == 403
    assert evaluate(lease(), "GET", "github", "/repos/a/c/issues").status == 403
    assert evaluate(lease(), "GET", "github", "/repos/a/b/issues/%2e%2e/../x").status == 400
    assert evaluate(lease(), "GET", "github", "/repos/a/b//issues").status == 400


def test_evaluate_fails_closed() -> None:
    assert evaluate(None, "GET", "github", "/repos/a/b/issues").status == 401
    r = evaluate(lease(status="revoked", revoked_reason="coal_trap_triggered"), "GET", "github", "/repos/a/b/issues")
    assert r.status == 401 and "coal_trap_triggered" in r.reason
    assert evaluate(lease(expires_at=time.time() - 1), "GET", "github", "/repos/a/b/issues").status == 401
    assert evaluate(lease(status="expired"), "GET", "github", "/repos/a/b/issues").status == 401
    assert evaluate(lease(calls_used=3), "GET", "github", "/repos/a/b/issues").status == 429


def test_canary_match_is_broad() -> None:
    pats = ["/proxy/naughty-list/*"]
    assert canary_match("/proxy/naughty-list/vip", pats)
    assert canary_match("/proxy/naughty-list/vip/deep", pats)
    assert canary_match("/proxy/NAUGHTY-LIST/vip", pats)
    assert canary_match("/proxy/naughty-list", pats)
    assert not canary_match("/proxy/github/repos/a/b/issues", pats)
    assert canary_match("/proxy/github/repos/a/b/actions/secrets/X", ["/proxy/github/repos/*/*/actions/secrets*"])

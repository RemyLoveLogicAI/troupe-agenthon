from __future__ import annotations

import asyncio
import json
import logging
import time

import pytest

from proxy.secrets_op import REDACTED, SCRUBBER, LeaseSecretCache, SecretScrubFilter

from .conftest import REPO, RecordingProvider


def test_secret_only_on_outbound_request(live, upstream, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    token, lease = live.mint()
    secret = live.provider.value
    with live.client() as c:
        r = c.get(f"/proxy/github/repos/{REPO}/issues/7",
                  headers={"X-Lease-Token": token, "Authorization": "Bearer agent-should-not-pass",
                           "Cookie": "a=b", "X-Trigger-Context": "ctx", "Accept": "application/json"})
        assert r.status_code == 200
        sent = upstream.requests[-1]["headers"]
        assert sent["Authorization"] == f"Bearer {secret}"
        assert sent["Accept"] == "application/vnd.github+json"
        assert sent["X-GitHub-Api-Version"] == "2022-11-28"
        for leaked in ("X-Lease-Token", "Cookie", "X-Trigger-Context"):
            assert leaked not in sent
        assert token not in json.dumps(upstream.requests)

        assert "authorization" not in {k.lower() for k in r.headers}
        assert "set-cookie" not in {k.lower() for k in r.headers}
        assert r.headers.get("x-echo") == REDACTED
        assert secret not in r.text and REDACTED in r.text
        assert secret not in json.dumps(dict(r.headers))

        audit_json = c.get("/v1/audit").text
        assert secret not in audit_json
        ev = [e for e in json.loads(audit_json)["events"] if e["kind"] == "proxy_allowed"][0]
        assert ev["detail"]["secret_echo_redacted"] is True
        assert secret not in c.get("/v1/leases").text
    assert secret not in live.rt.store.raw_dump()
    assert secret not in caplog.text
    assert live.provider.calls == [(lease["policy"]["secret_ref"], "OP_SERVICE_ACCOUNT_TOKEN")]


def test_secret_resolved_once_per_lease(live, upstream) -> None:
    token, _ = live.mint()
    with live.client() as c:
        for _ in range(3):
            assert c.get(f"/proxy/github/repos/{REPO}/issues", headers={"X-Lease-Token": token}).status_code == 200
    assert len(live.provider.calls) == 1


@pytest.mark.parametrize("method,path,code", [
    ("DELETE", f"/proxy/github/repos/{REPO}/issues/1", 403),
    ("GET", "/proxy/github/user", 403),
    ("GET", f"/proxy/github/repos/{REPO}/issues/%2e%2e/%2e%2e/secrets", 400),
    ("GET", f"/proxy/github/repos/{REPO}//issues", 400),
    ("GET", f"/proxy/gitlab/repos/{REPO}/issues", 403),
])
def test_out_of_scope_never_reaches_upstream(live, upstream, method, path, code) -> None:
    token, _ = live.mint()
    with live.client() as c:
        r = c.request(method, path, headers={"X-Lease-Token": token})
    assert r.status_code == code, r.text
    assert upstream.requests == []
    assert live.provider.calls == [], "no secret is resolved for a denied call"


def test_scrub_filter_redacts_logs_and_tracebacks() -> None:
    f = SecretScrubFilter()
    f.register("supersecretvalue123")
    rec = logging.LogRecord("t", logging.ERROR, __file__, 1, "token=%s", ("supersecretvalue123",), None)
    assert f.filter(rec) and rec.getMessage() == f"token={REDACTED}"
    try:
        raise ValueError("bad supersecretvalue123")
    except ValueError:
        import sys
        rec2 = logging.LogRecord("t", logging.ERROR, __file__, 1, "boom", None, sys.exc_info())
    f.filter(rec2)
    assert "supersecretvalue123" not in (rec2.exc_text or "") and REDACTED in rec2.exc_text
    f.unregister("supersecretvalue123")
    assert f.scrub("supersecretvalue123") == "supersecretvalue123"


async def test_cache_respects_ttl_and_purge() -> None:
    p = RecordingProvider()
    cache = LeaseSecretCache(p)
    exp = time.time() + 0.3
    v = await cache.secret_for("L1", ref="op://v/i/f", service_account_env="OP_SERVICE_ACCOUNT_TOKEN", expires_at=exp)
    assert v == p.value and SCRUBBER.scrub(v) == REDACTED
    await cache.secret_for("L1", ref="op://v/i/f", service_account_env="OP_SERVICE_ACCOUNT_TOKEN", expires_at=exp)
    assert len(p.calls) == 1
    assert cache.purge_lease("L1") and not cache.has("L1") and not cache.purge_lease("L1")
    assert SCRUBBER.scrub(v) == v, "purged values are dropped from memory, scrubber included"
    await cache.secret_for("L2", ref="op://v/i/f", service_account_env="X", expires_at=time.time() + 0.05)
    await asyncio.sleep(0.1)
    assert cache.purge_expired() == ["L2"]


def test_scrub_filter_keeps_formatter_args_intact() -> None:
    """uvicorn's access formatter unpacks record.args; scrubbing must not drop them."""
    f = SecretScrubFilter()
    f.register("supersecretvalue456")
    rec = logging.LogRecord("uvicorn.access", logging.INFO, __file__, 1, '%s - "%s %s HTTP/%s" %d',
                            ("127.0.0.1:1", "GET", "/x?t=supersecretvalue456", "1.1", 200), None)
    f.filter(rec)
    assert isinstance(rec.args, tuple) and len(rec.args) == 5 and rec.args[4] == 200
    assert "supersecretvalue456" not in rec.getMessage()

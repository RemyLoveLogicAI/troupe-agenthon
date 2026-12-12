from __future__ import annotations

import time
from pathlib import Path

from audit.store import Store
from packs.schema import LeasePolicy, RouteRule

from .conftest import ADMIN, REPO

H = {"X-Admin-Token": ADMIN}
ISSUES = f"/proxy/github/repos/{REPO}/issues"


def test_store_wal_and_append_only(tmp_path: Path) -> None:
    import sqlite3

    import pytest

    from audit.models import AuditEvent
    s = Store(tmp_path / "x.db")
    assert s.journal_mode() == "wal"
    s.append_audit(AuditEvent(ts=time.time(), kind="k", decision="info"))
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        s._db.execute("UPDATE audit_events SET kind='x'")
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        s._db.execute("DELETE FROM audit_events")
    pol = LeasePolicy(purpose="ppp", max_calls=2, secret_ref="op://v/i/f",
                      routes=[RouteRule(method="GET", service="github", path="/x")])
    lease, token = s.create_lease(pack_id="p", agent_id="a", policy=pol, ttl_s=60, purpose="ppp")
    assert token not in s.raw_dump(), "lease tokens must only be stored hashed"
    assert s.lease_by_token(token).lease_id == lease.lease_id
    assert s.consume_call(lease.lease_id) and s.consume_call(lease.lease_id)
    assert not s.consume_call(lease.lease_id), "atomic budget must stop at max_calls"
    assert s.revoke(lease.lease_id, "kill_switch") and not s.revoke(lease.lease_id, "again")
    assert s.get_lease(lease.lease_id).revoked_reason == "kill_switch"
    s.close()


def test_control_plane_requires_admin(live) -> None:
    with live.client() as c:
        assert c.post("/v1/leases", json={"agent_id": "triage-elf"}).status_code == 401
        assert c.post("/v1/leases", headers={"X-Admin-Token": "wrong" * 8},
                      json={"agent_id": "triage-elf"}).status_code == 401
        assert c.post("/v1/pack/reload", json={"pack": "ops-team.yaml"}).status_code == 401


def test_mint_use_revoke(live, upstream) -> None:
    token, lease = live.mint()
    assert lease["status"] == "active" and lease["max_calls"] == 10
    assert 59 <= lease["expires_at"] - lease["created_at"] <= 60
    with live.client() as c:
        assert c.get(ISSUES, headers={"X-Lease-Token": token}).status_code == 200
        assert c.get("/v1/leases", params={"status": "active"}).json()["leases"][0]["calls_used"] == 1
        r = c.post(f"/v1/leases/{lease['lease_id']}/revoke", headers=H, json={"reason": "kill_switch"})
        assert r.json()["lease"]["status"] == "revoked"
        before = len(upstream.requests)
        denied = c.get(ISSUES, headers={"X-Lease-Token": token})
        assert denied.status_code == 401 and "kill_switch" in denied.json()["error"]
        assert len(upstream.requests) == before
    assert not live.rt.cache.has(lease["lease_id"])


def test_unknown_or_policyless_agents(live) -> None:
    with live.client() as c:
        assert c.post("/v1/leases", headers=H, json={"agent_id": "grinch"}).status_code == 404
        assert c.post("/v1/leases", headers=H, json={"agent_id": "santa"}).status_code == 403
        assert c.get(ISSUES).status_code == 401
        assert c.get(ISSUES, headers={"X-Lease-Token": "tsl_bogus"}).status_code == 401


def test_ttl_expiry_sweeps_and_purges(live) -> None:
    token, lease = live.mint(ttl_s=1)
    with live.client() as c:
        assert c.get(ISSUES, headers={"X-Lease-Token": token}).status_code == 200
        assert live.rt.cache.has(lease["lease_id"])
        time.sleep(1.6)
        assert c.get(ISSUES, headers={"X-Lease-Token": token}).status_code == 401
    assert live.rt.store.get_lease(lease["lease_id"]).status == "expired"
    assert not live.rt.cache.has(lease["lease_id"])


def test_ttl_request_cannot_exceed_policy(live) -> None:
    _, lease = live.mint(ttl_s=9999)
    assert lease["expires_at"] - lease["created_at"] <= 60


def test_call_budget_is_enforced(live, upstream) -> None:
    token, _ = live.mint()
    with live.client() as c:
        codes = [c.get(ISSUES, headers={"X-Lease-Token": token}).status_code for _ in range(11)]
    assert codes[:10] == [200] * 10 and codes[10] == 429
    assert sum(1 for r in upstream.requests if r["path"].startswith(f"/repos/{REPO}/issues")) == 10


def test_pack_swap_zero_code_and_revokes_old_leases(live) -> None:
    token, lease = live.mint()
    with live.client() as c:
        assert c.post("/v1/pack/reload", headers=H, json={"pack": "../pyproject.toml"}).status_code in (400, 422)
        assert c.post("/v1/pack/reload", headers=H, json={"pack": "/etc/passwd"}).status_code in (400, 422)
        r = c.post("/v1/pack/reload", headers=H, json={"pack": "ops-team.yaml"})
        assert r.status_code == 200 and r.json()["pack"]["pack_id"] == "ops-team"
        assert lease["lease_id"] in r.json()["revoked_leases"]
        assert c.get(ISSUES, headers={"X-Lease-Token": token}).status_code == 401
        assert c.get("/v1/pack").json()["pack_id"] == "ops-team"
    t2, _ = live.mint("triage-oncall")
    with live.client() as c:
        assert c.get(ISSUES, headers={"X-Lease-Token": t2}).status_code == 200
        assert c.post(f"/proxy/github/repos/{REPO}/issues/1/labels", headers={"X-Lease-Token": t2},
                      json={"labels": ["bug"]}).status_code == 200
        assert c.post("/v1/pack/reload", headers=H, json={"pack": "north-pole.yaml"}).status_code == 200


def test_break_glass_one_shot(live, upstream) -> None:
    with live.client() as c:
        bad = c.post("/v1/break-glass", json={"agent_id": "triage-elf", "reason": "need the list",
                                               "method": "GET", "service": "naughty-list", "path": "/vip"})
        assert bad.status_code in (400, 403)
        req = c.post("/v1/break-glass", json={"agent_id": "triage-elf", "reason": "read issue 7 comments",
                                               "method": "GET", "service": "github",
                                               "path": f"/repos/{REPO}/issues/7"})
        assert req.status_code == 201, req.text
        rid, claim = req.json()["request"]["request_id"], req.json()["claim_code"]
        assert c.post(f"/v1/break-glass/{rid}/claim", json={"claim_code": claim}).status_code == 404
        assert c.post(f"/v1/break-glass/{rid}/approve").status_code == 401
        ap = c.post(f"/v1/break-glass/{rid}/approve", headers=H)
        assert ap.status_code == 200 and ap.json()["lease"]["max_calls"] == 1
        assert ap.json()["lease"]["expires_at"] - ap.json()["lease"]["created_at"] <= 60
        assert "token" not in ap.json()
        assert c.post(f"/v1/break-glass/{rid}/claim", json={"claim_code": "tsc_wrongwrong"}).status_code == 404
        tok = c.post(f"/v1/break-glass/{rid}/claim", json={"claim_code": claim}).json()["token"]
        assert c.post(f"/v1/break-glass/{rid}/claim", json={"claim_code": claim}).status_code == 404
        hdr = {"X-Lease-Token": tok}
        assert c.get(ISSUES, headers=hdr).status_code == 403, "break-glass lease is exactly one route"
        assert c.get(f"/proxy/github/repos/{REPO}/issues/7", headers=hdr).status_code == 200
        assert c.get(f"/proxy/github/repos/{REPO}/issues/7", headers=hdr).status_code == 429
        assert c.post(f"/v1/break-glass/{rid}/approve", headers=H).status_code == 409

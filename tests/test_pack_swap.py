"""One-file pack swaps over the live HTTP API: same engine, three casts, zero code changes."""
from __future__ import annotations

import httpx
import pytest

from .conftest import ADMIN, SECRET_REF

H = {"X-Admin-Token": ADMIN}
CASTS = {
    "north-pole.yaml": ("north-pole", "santa", "rudolph-sentinel"),
    "dunder-mifflin.yaml": ("dunder-mifflin", "michael", "dwight"),
    "ops-team.yaml": ("ops-team", "incident-commander", "release-auditor"),
}


def _reload(c: httpx.Client, name: str) -> dict:
    r = c.post("/v1/pack/reload", headers=H, json={"pack": name})
    assert r.status_code == 200, r.text
    return r.json()


def test_every_pack_swaps_in_and_coordinator_gets_no_egress(live) -> None:
    with live.client() as c:
        assert set(c.get("/v1/packs").json()["available"]) == set(CASTS)
        for name, (pack_id, coordinator, worker) in CASTS.items():
            assert _reload(c, name)["pack"]["pack_id"] == pack_id
            assert c.get("/v1/pack").json()["file"] == name
            if pack_id != "ops-team":
                assert c.post("/v1/leases", headers=H, json={"agent_id": coordinator}).status_code == 403
            else:
                assert c.post("/v1/leases", headers=H, json={"agent_id": coordinator}).status_code == 201
            assert c.post("/v1/leases", headers=H, json={"agent_id": worker}).status_code == 201


def test_swap_revokes_every_active_lease_and_purges_secrets(live) -> None:
    token, lease = live.mint("triage-elf")
    with live.client() as c:
        assert c.get("/proxy/github/repos/acme/widgets/issues", headers={"X-Lease-Token": token}).status_code == 200
        assert live.rt.cache.has(lease["lease_id"])
        out = _reload(c, "dunder-mifflin.yaml")
        assert out["revoked_leases"] == [lease["lease_id"]]
        assert not live.rt.cache.has(lease["lease_id"])
        r = c.get("/proxy/github/repos/acme/widgets/issues", headers={"X-Lease-Token": token})
        assert r.status_code == 401 and "pack_reloaded" in r.json()["error"]


def test_reloading_the_same_pack_still_revokes(live) -> None:
    _, lease = live.mint("triage-elf")
    with live.client() as c:
        assert _reload(c, "north-pole.yaml")["revoked_leases"] == [lease["lease_id"]]


def test_reload_rejects_unknown_and_traversal_names(live) -> None:
    with live.client() as c:
        for bad in ("nope.yaml", "../pyproject.toml", "/etc/passwd"):
            assert c.post("/v1/pack/reload", headers=H, json={"pack": bad}).status_code == 400
        assert c.get("/v1/pack").json()["pack_id"] == "north-pole"


@pytest.mark.parametrize("name", list(CASTS))
def test_every_pack_declares_coal_trap_decoys(live, name: str) -> None:
    with live.client() as c:
        _reload(c, name)
        assert c.get("/v1/pack").json()["canary_routes"]


def test_dasher_release_runs_on_its_own_service_account(live, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TROUPE_RELEASE_SECRET_REF", SECRET_REF)
    monkeypatch.setenv("TROUPE_RELEASE_SA_ENV", "OP_SA_RELEASES")
    with live.client() as c:
        _reload(c, "north-pole.yaml")
        members = {m["agent_id"]: m for m in c.get("/v1/pack").json()["cast"]}
    assert members["dasher-release"]["policy"]["service_account_env"] == "OP_SA_RELEASES"
    assert members["triage-elf"]["policy"]["service_account_env"] == "OP_SERVICE_ACCOUNT_TOKEN"
    _, lease = live.mint("dasher-release")
    assert lease["policy"]["service_account_env"] == "OP_SA_RELEASES" and lease["max_calls"] == 3
    assert [r for r in lease["policy"]["routes"] if r["method"] == "POST"] == [
        {"method": "POST", "service": "github", "path": "/repos/acme/widgets/releases"}]


def test_read_only_reindeer_cannot_write(live, upstream) -> None:
    token, _ = live.mint("comet-scout")
    with live.client() as c:
        r = c.post("/proxy/github/repos/acme/widgets/issues/1/labels", headers={"X-Lease-Token": token},
                   json={"labels": ["bug"]})
    assert r.status_code == 403 and r.json()["error"] == "route_not_in_lease"
    assert not [x for x in upstream.requests if x["method"] == "POST"]


def test_naughty_list_burns_the_lease_for_any_reindeer(live, upstream) -> None:
    token, lease = live.mint("rudolph-sentinel")
    with live.client() as c:
        r = c.get("/proxy/naughty-list/vip", headers={"X-Lease-Token": token})
        assert r.status_code == 403 and r.json()["lease_revoked"] is True
        follow = c.get("/proxy/github/repos/acme/widgets/code-scanning/alerts", headers={"X-Lease-Token": token})
        assert follow.status_code == 401
    assert not live.rt.cache.has(lease["lease_id"])
    assert not upstream.requests

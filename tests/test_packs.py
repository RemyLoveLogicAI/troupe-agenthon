from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path

import pytest
import yaml

from packs.loader import PackError, list_packs, load_pack_file, resolve_pack_name

from .conftest import REPO, ROOT, SECRET_REF

PACKS = ROOT / "packs"
ENV = {"TROUPE_GITHUB_SECRET_REF": SECRET_REF}


def test_all_packs_load_and_bind_repo() -> None:
    np = load_pack_file(PACKS / "north-pole.yaml", repo=REPO, env=ENV)
    ops = load_pack_file(PACKS / "ops-team.yaml", repo=REPO, env=ENV)
    assert [m.agent_id for m in np.cast] == [
        "santa", "triage-elf", "builder-elf", "rudolph-sentinel", "comet-scout", "dasher-release"]
    assert [m.agent_id for m in ops.cast] == ["incident-commander", "triage-oncall", "release-auditor"]
    elf = np.member("triage-elf").turnstile
    assert elf is not None and elf.ttl_s == 60 and elf.max_calls == 10
    assert elf.secret_ref == SECRET_REF and elf.secret_configured
    assert {(r.method, r.path) for r in elf.routes} == {
        ("GET", f"/repos/{REPO}/issues"), ("GET", f"/repos/{REPO}/issues/*"),
        ("POST", f"/repos/{REPO}/issues/*/labels")}
    assert "/proxy/naughty-list/*" in np.all_canary_routes()
    assert np.member("santa").turnstile is None
    assert REPO in elf.purpose


def test_placeholder_ref_marks_role_unconfigured() -> None:
    pack = load_pack_file(PACKS / "north-pole.yaml", repo=REPO, env={})
    pol = pack.member("triage-elf").turnstile
    assert pol is not None and not pol.secret_configured


def test_service_account_env_is_one_yaml_line(tmp_path: Path) -> None:
    ops = load_pack_file(PACKS / "ops-team.yaml", repo=REPO, env={**ENV, "TROUPE_IC_SA_ENV": "OP_SA_INCIDENTS"})
    assert ops.member("incident-commander").turnstile.service_account_env == "OP_SA_INCIDENTS"
    assert ops.member("triage-oncall").turnstile.service_account_env == "OP_SERVICE_ACCOUNT_TOKEN"


def test_repo_required_when_routes_use_placeholders() -> None:
    with pytest.raises(PackError, match="TROUPE_REPO"):
        load_pack_file(PACKS / "north-pole.yaml", repo=None, env=ENV)


def test_invalid_pack_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("spec: troupe/1.0\npack_id: bad\ntitle: x\ncast: []\ngraph: {flow: [a]}\n")
    with pytest.raises(PackError, match="failed validation"):
        load_pack_file(bad, repo=REPO, env=ENV)
    route = tmp_path / "route.yaml"
    data = yaml.safe_load((PACKS / "north-pole.yaml").read_text())
    data["cast"][1]["turnstile"]["routes"][0]["path"] = "/repos/../admin"
    route.write_text(yaml.safe_dump(data))
    with pytest.raises(PackError):
        load_pack_file(route, repo=REPO, env=ENV)


@pytest.mark.parametrize("name", ["../pyproject.toml", "/etc/passwd", "sub/x.yaml", "x.txt", "..yaml",
                                  "north-pole.yaml/..", "%2e%2e/x.yaml", ""])
def test_resolve_pack_name_blocks_traversal(name: str) -> None:
    with pytest.raises(PackError):
        resolve_pack_name(PACKS, name)


def test_resolve_pack_name_blocks_symlink_escape(tmp_path: Path) -> None:
    packs = tmp_path / "packs"
    packs.mkdir()
    outside = tmp_path / "evil.yaml"
    outside.write_text("x: 1")
    os.symlink(outside, packs / "evil.yaml")
    with pytest.raises(PackError):
        resolve_pack_name(packs, "evil.yaml")


def test_list_and_resolve() -> None:
    assert list_packs(PACKS) == ["dunder-mifflin.yaml", "north-pole.yaml", "ops-team.yaml"]
    assert resolve_pack_name(PACKS, "ops-team.yaml") == (PACKS / "ops-team.yaml").resolve()


_TROUPE_SRC = os.environ.get("TROUPE_SRC", "")  # path to a local Troupe checkout's src/ dir; unset skips
TROUPE_SCHEMA = Path(_TROUPE_SRC) / "troupe" / "schema.py"


@pytest.mark.skipif(not TROUPE_SCHEMA.is_file(),
                    reason="set TROUPE_SRC to a local Troupe checkout src/ dir to run the cross-schema check")
@pytest.mark.parametrize("name", ["dunder-mifflin.yaml", "north-pole.yaml", "ops-team.yaml"])
def test_packs_validate_under_troupe_schema(name: str) -> None:
    spec = importlib.util.spec_from_file_location("troupe_schema_under_test", TROUPE_SCHEMA)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    raw = yaml.safe_load((PACKS / name).read_text())
    pack = mod.PersonaPack.model_validate(raw)
    assert pack.pack_id == raw["pack_id"]
    for card in pack.cast:
        assert card.role in pack.roles
    # Troupe's dual-channel envelope accepts what the runner emits.
    env = mod.DualChannelResponse.model_validate({
        "agent_id": pack.cast[1].agent_id, "character": pack.cast[1].character,
        "roleplay": {"dialogue": "hi"}, "task": {"role": pack.cast[1].role, "summary": "ok", "data": {}}})
    assert env.spec == "troupe/1.0"

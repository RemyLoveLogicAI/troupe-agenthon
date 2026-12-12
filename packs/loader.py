"""Load Troupe-compatible packs from packs/, with ${ENV} interpolation and traversal-safe reload."""
from __future__ import annotations

import logging
import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from .schema import Pack

log = logging.getLogger("troupe.packs")
_ENV_REF = re.compile(r"\$\{([A-Z_][A-Z0-9_]*)(?::-([^}]*))?\}")
_PACK_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,100}\.ya?ml$")


class PackError(ValueError):
    """Pack could not be found, read, or validated."""


def _interpolate(value: Any, env: Mapping[str, str]) -> Any:
    if isinstance(value, str):
        def sub(m: re.Match[str]) -> str:
            name, default = m.group(1), m.group(2)
            got = env.get(name, "")
            if got:
                return got
            if default is not None:
                return default
            raise PackError(f"pack references ${{{name}}} but it is unset and has no default")
        return _ENV_REF.sub(sub, value)
    if isinstance(value, list):
        return [_interpolate(v, env) for v in value]
    if isinstance(value, dict):
        return {k: _interpolate(v, env) for k, v in value.items()}
    return value


def _fill_repo(pack: Pack, repo: str | None) -> Pack:
    """Substitute {owner}/{repo} in route globs; refuse to run a pack that needs a repo without one."""
    needs = any(
        "{owner}" in r.path or "{repo}" in r.path
        for m in pack.cast if m.turnstile for r in m.turnstile.routes
    )
    if not needs:
        return pack
    if not repo:
        raise PackError(f"pack '{pack.pack_id}' routes use {{owner}}/{{repo}}; set TROUPE_REPO=owner/repo")
    owner, name = repo.split("/", 1)
    data = pack.model_dump()
    for m in data["cast"]:
        if m.get("turnstile"):
            for r in m["turnstile"]["routes"]:
                r["path"] = r["path"].replace("{owner}", owner).replace("{repo}", name)
            m["turnstile"]["purpose"] = m["turnstile"]["purpose"].replace("{owner}", owner).replace("{repo}", name)
    return Pack.model_validate(data)


def validate_secret_refs(pack: Pack) -> list[str]:
    """Syntax-check every configured op:// ref with the 1Password SDK (offline, no API reads)."""
    warnings: list[str] = []
    try:
        from onepassword.secrets import Secrets
    except Exception as e:  # noqa: BLE001 - SDK missing or native core failed to load
        return [f"onepassword-sdk unavailable for ref validation: {type(e).__name__}"]
    for m in pack.cast:
        if not m.turnstile:
            continue
        if not m.turnstile.secret_configured:
            warnings.append(f"{m.agent_id}: secret_ref is still a placeholder; leases will be refused")
            continue
        try:
            Secrets.validate_secret_reference(m.turnstile.secret_ref)
        except Exception as e:  # noqa: BLE001 - SDK raises its own error types
            raise PackError(f"{m.agent_id}: invalid secret_ref ({type(e).__name__})") from e
    return warnings


def load_pack_file(path: Path, *, repo: str | None = None,
                   env: Mapping[str, str] | None = None, check_refs: bool = True) -> Pack:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError as e:
        raise PackError(f"pack not found: {path.name}") from e
    except yaml.YAMLError as e:
        raise PackError(f"pack {path.name} is not valid YAML: {e}") from e
    if not isinstance(raw, dict):
        raise PackError(f"pack {path.name} must be a mapping")
    raw = _interpolate(raw, os.environ if env is None else env)
    try:
        pack = Pack.model_validate(raw)
    except ValidationError as e:
        raise PackError(f"pack {path.name} failed validation: {e.errors(include_url=False)}") from e
    pack = _fill_repo(pack, repo)
    if check_refs:
        for w in validate_secret_refs(pack):
            log.warning("pack %s: %s", pack.pack_id, w)
    return pack


def resolve_pack_name(packs_dir: Path, name: str) -> Path:
    """Map a bare pack file name to a file strictly inside packs_dir (no traversal, no symlink escape)."""
    if not isinstance(name, str) or not _PACK_NAME.match(name) or ".." in name:
        raise PackError("pack name must be a plain file name like 'ops-team.yaml'")
    base = packs_dir.resolve()
    candidate = (base / name).resolve()
    if not candidate.is_relative_to(base) or candidate.parent != base:
        raise PackError("pack must live directly inside the packs directory")
    if not candidate.is_file():
        raise PackError(f"pack not found: {name}")
    return candidate


def list_packs(packs_dir: Path) -> list[str]:
    return sorted(p.name for p in packs_dir.iterdir() if p.is_file() and _PACK_NAME.match(p.name))

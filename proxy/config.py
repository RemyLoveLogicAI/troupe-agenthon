"""Environment-driven settings. Fail fast on bad config; never hold secret values here."""
from __future__ import annotations

import os
import re
import secrets
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

_REPO_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")
_SERVICE_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
_LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


class ConfigError(ValueError):
    """Raised when the environment cannot produce a safe, runnable config."""


def _check_upstream(name: str, url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in {"https", "http"} or not parsed.netloc:
        raise ConfigError(f"{name} must be an absolute http(s) URL, got {url!r}")
    if parsed.scheme == "http" and parsed.hostname not in _LOCAL_HOSTS:
        raise ConfigError(f"{name} must use https unless it points at localhost")
    if parsed.query or parsed.fragment or parsed.username or parsed.password:
        raise ConfigError(f"{name} must not carry credentials, query or fragment")
    return url.rstrip("/")


@dataclass(frozen=True)
class Settings:
    host: str = "127.0.0.1"
    port: int = 8787
    db_path: Path = Path(".troupe/troupe.db")
    packs_dir: Path = Path("packs")
    pack_path: Path = Path("packs/north-pole.yaml")
    repo: str | None = None
    upstreams: dict[str, str] = field(default_factory=lambda: {"github": "https://api.github.com"})
    admin_token: str = ""
    admin_token_file: Path = Path(".troupe/admin.token")
    admin_token_generated: bool = False
    decoy_tokens: tuple[str, ...] = ()
    ui_path: Path = Path(__file__).resolve().parents[1] / "audit" / "ui" / "index.html"
    max_ttl_s: int = 3600
    max_body_bytes: int = 1_048_576
    upstream_timeout_s: float = 15.0
    log_level: str = "INFO"
    sweep_interval_s: float = 1.0

    @property
    def owner(self) -> str | None:
        return self.repo.split("/", 1)[0] if self.repo else None

    @property
    def repo_name(self) -> str | None:
        return self.repo.split("/", 1)[1] if self.repo else None

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        env = dict(os.environ if env is None else env)

        host = env.get("TROUPE_HOST", "127.0.0.1").strip()
        if not host:
            raise ConfigError("TROUPE_HOST must not be empty")
        try:
            port = int(env.get("TROUPE_PORT", "8787"))
        except ValueError as e:
            raise ConfigError("TROUPE_PORT must be an integer") from e
        if not 1 <= port <= 65535:
            raise ConfigError("TROUPE_PORT must be between 1 and 65535")

        pack_path = Path(env.get("TROUPE_PACK_PATH", "packs/north-pole.yaml")).expanduser()
        packs_dir = Path(env.get("TROUPE_PACKS_DIR", str(pack_path.parent))).expanduser()
        if not packs_dir.is_dir():
            raise ConfigError(f"packs directory not found: {packs_dir}")
        if not pack_path.is_file():
            raise ConfigError(f"TROUPE_PACK_PATH not found: {pack_path}")
        if not pack_path.resolve().is_relative_to(packs_dir.resolve()):
            raise ConfigError("TROUPE_PACK_PATH must live inside the packs directory")

        repo = env.get("TROUPE_REPO", "").strip() or None
        if repo is not None and not _REPO_RE.match(repo):
            raise ConfigError(f"TROUPE_REPO must look like owner/repo, got {repo!r}")

        upstreams = {"github": _check_upstream(
            "TROUPE_GITHUB_UPSTREAM", env.get("TROUPE_GITHUB_UPSTREAM", "https://api.github.com"))}
        for key, value in env.items():
            if key.startswith("TROUPE_UPSTREAM_") and value.strip():
                svc = key.removeprefix("TROUPE_UPSTREAM_").lower().replace("_", "-")
                if not _SERVICE_RE.match(svc):
                    raise ConfigError(f"{key}: bad service name {svc!r}")
                upstreams[svc] = _check_upstream(key, value.strip())

        admin_file = Path(env.get("TROUPE_ADMIN_TOKEN_FILE", ".troupe/admin.token")).expanduser()
        admin_token = env.get("TROUPE_ADMIN_TOKEN", "").strip()
        generated = False
        if admin_token and len(admin_token) < 24:
            raise ConfigError("TROUPE_ADMIN_TOKEN must be at least 24 characters")
        if not admin_token:
            admin_token, generated = _load_or_create_admin_token(admin_file)

        decoys = tuple(t.strip() for t in env.get("TROUPE_DECOY_TOKENS", "").split(",") if t.strip())
        if any(len(t) < 12 for t in decoys):
            raise ConfigError("each TROUPE_DECOY_TOKENS entry must be at least 12 characters")

        try:
            max_ttl = int(env.get("TROUPE_MAX_TTL_S", "3600"))
            timeout = float(env.get("TROUPE_UPSTREAM_TIMEOUT_S", "15"))
        except ValueError as e:
            raise ConfigError("TROUPE_MAX_TTL_S / TROUPE_UPSTREAM_TIMEOUT_S must be numeric") from e
        if not 1 <= max_ttl <= 86400:
            raise ConfigError("TROUPE_MAX_TTL_S must be between 1 and 86400")

        level = env.get("TROUPE_LOG_LEVEL", "INFO").upper()
        if level not in {"DEBUG", "INFO", "WARNING", "ERROR"}:
            raise ConfigError("TROUPE_LOG_LEVEL must be DEBUG, INFO, WARNING or ERROR")

        kwargs: dict = {}
        if env.get("TROUPE_UI_PATH"):
            kwargs["ui_path"] = Path(env["TROUPE_UI_PATH"]).expanduser()
        return cls(
            host=host, port=port,
            db_path=Path(env.get("TROUPE_DB_PATH", ".troupe/troupe.db")).expanduser(),
            packs_dir=packs_dir, pack_path=pack_path, repo=repo, upstreams=upstreams,
            admin_token=admin_token, admin_token_file=admin_file, admin_token_generated=generated,
            decoy_tokens=decoys, max_ttl_s=max_ttl, upstream_timeout_s=timeout, log_level=level,
            **kwargs,
        )


def _load_or_create_admin_token(path: Path) -> tuple[str, bool]:
    """Admin token guards the control plane (mint, revoke, reload, approve) from the agent."""
    if path.is_file():
        token = path.read_text(encoding="utf-8").strip()
        if len(token) >= 24:
            return token, False
    path.parent.mkdir(parents=True, exist_ok=True)
    token = "tsa_" + secrets.token_urlsafe(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(token + "\n")
    return token, True

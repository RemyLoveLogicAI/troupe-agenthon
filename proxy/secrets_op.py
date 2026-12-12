"""1Password secret resolution, per-lease in-memory cache, and log scrubbing.

Only explicit op://<vault-id>/<item-id>/<field> refs are resolved (no items.list / tag scans).
One SDK Client per service-account env var, so a high-risk role can move to its own
vault + Service Account by changing 'service_account_env' in the pack.
"""
from __future__ import annotations

import asyncio
import logging
import os
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from . import __version__

log = logging.getLogger("troupe.secrets")
REDACTED = "[REDACTED]"


class SecretUnavailable(RuntimeError):
    """The secret could not be resolved (unset token, bad ref, SDK/API failure)."""


@runtime_checkable
class SecretProvider(Protocol):
    async def resolve(self, ref: str, *, service_account_env: str) -> str: ...
    def configured(self, service_account_env: str) -> bool: ...
    def validate(self, ref: str) -> None: ...


class OnePasswordSecretProvider:
    """Resolves op:// refs with onepassword-sdk Service Account clients, keyed by env-var name."""

    def __init__(self, env: Mapping[str, str] | None = None) -> None:
        self._env = os.environ if env is None else env
        self._clients: dict[str, Any] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    def configured(self, service_account_env: str) -> bool:
        return bool(self._env.get(service_account_env, "").strip())

    def validate(self, ref: str) -> None:
        from onepassword.secrets import Secrets
        Secrets.validate_secret_reference(ref)

    async def _client(self, env_name: str) -> Any:
        if env_name in self._clients:
            return self._clients[env_name]
        lock = self._locks.setdefault(env_name, asyncio.Lock())
        async with lock:
            if env_name in self._clients:
                return self._clients[env_name]
            token = self._env.get(env_name, "").strip()
            if not token:
                raise SecretUnavailable(f"{env_name} is not set")
            from onepassword.client import Client
            try:
                client = await Client.authenticate(
                    auth=token, integration_name="troupe-agenthon", integration_version=__version__)
            except Exception as e:  # noqa: BLE001 - SDK error types vary by version
                raise SecretUnavailable(f"1Password authentication failed for {env_name}: {type(e).__name__}") from e
            self._clients[env_name] = client
            log.info("1Password client ready for %s", env_name)
            return client

    async def resolve(self, ref: str, *, service_account_env: str) -> str:
        client = await self._client(service_account_env)
        try:
            value = await client.secrets.resolve(ref)
        except Exception as e:  # noqa: BLE001
            raise SecretUnavailable(f"1Password could not resolve the role's secret_ref: {type(e).__name__}") from e
        if not value:
            raise SecretUnavailable("1Password returned an empty secret")
        return value


class SecretScrubFilter(logging.Filter):
    """Redacts every live secret value from log messages, args and exception text."""

    def __init__(self) -> None:
        super().__init__("troupe-scrub")
        self._values: dict[str, int] = {}
        self._lock = threading.Lock()

    def register(self, value: str) -> None:
        if len(value) < 4:
            return
        with self._lock:
            self._values[value] = self._values.get(value, 0) + 1

    def unregister(self, value: str) -> None:
        with self._lock:
            n = self._values.get(value, 0) - 1
            if n <= 0:
                self._values.pop(value, None)
            else:
                self._values[value] = n

    def scrub(self, text: str) -> str:
        with self._lock:
            values = sorted(self._values, key=len, reverse=True)
        for v in values:
            if v in text:
                text = text.replace(v, REDACTED)
        return text

    def _scrub_arg(self, a: Any) -> Any:
        if isinstance(a, str):
            return self.scrub(a)
        if a is None or isinstance(a, (int, float, bool)):
            return a
        text = str(a)
        cleaned = self.scrub(text)
        return cleaned if cleaned != text else a

    def filter(self, record: logging.LogRecord) -> bool:
        # Scrub msg and each arg in place so formatters that rely on record.args (uvicorn access) keep working.
        if isinstance(record.msg, str):
            record.msg = self.scrub(record.msg)
        else:
            text = str(record.msg)
            cleaned = self.scrub(text)
            if cleaned != text:
                record.msg = cleaned
        if isinstance(record.args, tuple):
            record.args = tuple(self._scrub_arg(a) for a in record.args)
        elif isinstance(record.args, dict):
            record.args = {k: self._scrub_arg(v) for k, v in record.args.items()}
        if record.exc_info and record.exc_info[1] is not None:
            import traceback
            record.exc_text = self.scrub("".join(traceback.format_exception(*record.exc_info)))
            record.exc_info = None
        elif record.exc_text:
            record.exc_text = self.scrub(record.exc_text)
        return True


SCRUBBER = SecretScrubFilter()


def install_scrubber(logger: logging.Logger | None = None) -> None:
    """Attach the scrubber to every handler on root plus uvicorn's loggers."""
    targets = [logger] if logger else [logging.getLogger(n) for n in ("", "uvicorn", "uvicorn.error", "uvicorn.access")]
    for lg in targets:
        for h in lg.handlers:
            if SCRUBBER not in h.filters:
                h.addFilter(SCRUBBER)
        if SCRUBBER not in lg.filters:
            lg.addFilter(SCRUBBER)


@dataclass
class _Entry:
    value: str
    expires_at: float


class LeaseSecretCache:
    """Secrets cached per lease_id only until that lease's expiry; purged on revoke/expiry/Coal Trap."""

    def __init__(self, provider: SecretProvider, scrubber: SecretScrubFilter = SCRUBBER) -> None:
        self.provider = provider
        self.scrubber = scrubber
        self._cache: dict[str, _Entry] = {}

    async def secret_for(self, lease_id: str, *, ref: str, service_account_env: str, expires_at: float) -> str:
        now = time.time()
        hit = self._cache.get(lease_id)
        if hit is not None:
            if now < hit.expires_at:
                return hit.value
            self.purge_lease(lease_id)
        if now >= expires_at:
            raise SecretUnavailable("lease expired before secret resolution")
        value = await self.provider.resolve(ref, service_account_env=service_account_env)
        self.scrubber.register(value)
        self._cache[lease_id] = _Entry(value, expires_at)
        return value

    def purge_lease(self, lease_id: str) -> bool:
        entry = self._cache.pop(lease_id, None)
        if entry is None:
            return False
        self.scrubber.unregister(entry.value)
        entry.value = ""
        return True

    def purge_expired(self, now: float | None = None) -> list[str]:
        now = time.time() if now is None else now
        due = [k for k, e in self._cache.items() if now >= e.expires_at]
        for k in due:
            self.purge_lease(k)
        return due

    def has(self, lease_id: str) -> bool:
        return lease_id in self._cache

    def __len__(self) -> int:
        return len(self._cache)

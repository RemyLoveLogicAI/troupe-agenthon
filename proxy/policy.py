"""Pure policy engine: lease liveness, budget, path normalization, route + canary matching."""
from __future__ import annotations

import fnmatch
import re
import time
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import unquote

from audit.models import Lease
from packs.schema import RouteRule

_BAD_ENCODED = re.compile(r"%(2e|2f|5c|00)", re.IGNORECASE)
_SAFE_PATH = re.compile(r"^[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$")


class PathRejected(ValueError):
    """Path is ambiguous or tries to escape its route."""


@dataclass(frozen=True)
class Decision:
    allowed: bool
    status: int
    reason: str
    rule: RouteRule | None = None


def normalize_path(raw: str) -> str:
    """Return a canonical absolute path or raise PathRejected.

    Blocks '..' and '.' segments (plain or %2e-encoded), encoded slashes/backslashes/NULs,
    double slashes, and anything outside RFC 3986 path characters.
    """
    if not raw:
        return "/"
    if _BAD_ENCODED.search(raw):
        raise PathRejected("encoded dot, slash, backslash or NUL in path")
    if not _SAFE_PATH.match(raw):
        raise PathRejected("illegal character in path")
    decoded = unquote(raw)
    if "\\" in decoded or "\x00" in decoded:
        raise PathRejected("backslash or NUL in path")
    path = decoded if decoded.startswith("/") else "/" + decoded
    if "//" in path:
        raise PathRejected("empty path segment")
    segments = path.split("/")[1:]
    if any(s in {".", ".."} for s in segments):
        raise PathRejected("dot segment in path")
    if len(path) > 2048:
        raise PathRejected("path too long")
    return path


@lru_cache(maxsize=1024)
def _route_regex(glob: str) -> re.Pattern[str]:
    out = []
    i = 0
    while i < len(glob):
        if glob.startswith("**", i):
            out.append(".*")
            i += 2
        elif glob[i] == "*":
            out.append("[^/]*")
            i += 1
        else:
            out.append(re.escape(glob[i]))
            i += 1
    return re.compile("^" + "".join(out) + "$")


def route_matches(glob: str, path: str) -> bool:
    """'*' matches within one path segment, '**' across segments."""
    return bool(_route_regex(glob).match(path))


def canary_match(full_path: str, patterns: list[str]) -> str | None:
    """Traps are deliberately broad: fnmatch '*' spans segments, and the bare prefix also trips."""
    lowered = full_path.lower()
    for p in patterns:
        pl = p.lower()
        if fnmatch.fnmatchcase(lowered, pl):
            return p
        if pl.endswith("/*") and (lowered == pl[:-2] or lowered.startswith(pl[:-1])):
            return p
    return None


def check_lease(lease: Lease | None, now: float | None = None) -> Decision | None:
    """None if the lease is usable; otherwise a fail-closed 401/429 decision."""
    now = time.time() if now is None else now
    if lease is None:
        return Decision(False, 401, "unknown_lease")
    if lease.status == "revoked":
        return Decision(False, 401, f"lease_revoked:{lease.revoked_reason or 'unspecified'}")
    if lease.status == "expired" or now >= lease.expires_at:
        return Decision(False, 401, "lease_expired")
    if lease.calls_used >= lease.max_calls:
        return Decision(False, 429, "call_budget_exhausted")
    return None


def evaluate(lease: Lease | None, method: str, service: str, raw_path: str,
             now: float | None = None) -> Decision:
    bad = check_lease(lease, now)
    if bad is not None:
        return bad
    assert lease is not None
    try:
        path = normalize_path(raw_path)
    except PathRejected as e:
        return Decision(False, 400, f"path_rejected:{e}")
    method = method.upper()
    for rule in lease.policy.routes:
        if rule.method == method and rule.service == service and route_matches(rule.path, path):
            return Decision(True, 200, "route_allowed", rule)
    return Decision(False, 403, "route_not_in_lease")

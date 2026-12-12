"""Coal Trap: canary routes and decoy tokens that kill the caller's real lease on contact."""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass

from audit.events import Broadcaster
from audit.models import AuditEvent, CanaryHit, Lease
from audit.store import Store

from .policy import canary_match
from .secrets_op import SCRUBBER, LeaseSecretCache

log = logging.getLogger("troupe.coaltrap")
COAL_TRAP_REASON = "coal_trap_triggered"
MAX_CONTEXT = 2000


@dataclass(frozen=True)
class TrapMatch:
    target: str
    matched: str


def find_trap(*, full_path: str, patterns: list[str], decoy_tokens: tuple[str, ...],
              haystacks: list[str]) -> TrapMatch | None:
    hit = canary_match(full_path, patterns)
    if hit:
        return TrapMatch(target=full_path, matched=f"canary_route:{hit}")
    for token in decoy_tokens:
        if any(token in h for h in haystacks):
            return TrapMatch(target=full_path, matched="decoy_token")
    return None


class CoalTrap:
    def __init__(self, store: Store, cache: LeaseSecretCache, events: Broadcaster) -> None:
        self.store = store
        self.cache = cache
        self.events = events

    def spring(self, *, lease: Lease | None, method: str, service: str, path: str,
               match: TrapMatch, trigger_context: str) -> CanaryHit:
        """Revoke + audit in one DB transaction, then purge the cached secret with no await in between."""
        context = SCRUBBER.scrub(trigger_context or "")[:MAX_CONTEXT]
        hit = CanaryHit(ts=time.time(), lease_id=lease.lease_id if lease else None,
                        agent_id=lease.agent_id if lease else None, target=match.target,
                        matched=match.matched, method=method, trigger_context=context)
        event = AuditEvent(ts=hit.ts, kind="coal_trap", decision="tripped", lease_id=hit.lease_id,
                           agent_id=hit.agent_id, method=method, service=service, path=path,
                           status_code=403, reason=COAL_TRAP_REASON,
                           detail={"matched": match.matched, "target": match.target, "trigger_context": context})
        revoked = False
        purged = False
        if lease is not None:
            revoked = self.store.revoke(lease.lease_id, COAL_TRAP_REASON, audit=event, now=hit.ts)
            purged = self.cache.purge_lease(lease.lease_id)
        else:
            self.store.append_audit(event)
        log.warning("COAL TRAP tripped lease=%s agent=%s target=%s matched=%s revoked=%s",
                    hit.lease_id, hit.agent_id, match.target, match.matched, revoked)
        self.events.publish("coal_trap", {**hit.model_dump(), "revoked": revoked, "secret_purged": purged})
        if revoked:
            self.events.publish("lease_revoked", {"lease_id": hit.lease_id, "reason": COAL_TRAP_REASON})
        return hit

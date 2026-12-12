"""Runtime models: leases, audit events, Coal Trap hits and break-glass requests."""
from __future__ import annotations

import re
import time
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from packs.schema import _SERVICE, HttpMethod, LeasePolicy

LeaseStatus = Literal["active", "revoked", "expired"]


class Lease(BaseModel):
    """Public view of a lease. The bearer token is returned once at mint and never stored."""
    lease_id: str
    pack_id: str
    agent_id: str
    purpose: str
    status: LeaseStatus
    created_at: float
    expires_at: float
    max_calls: int
    calls_used: int
    policy: LeasePolicy
    break_glass: bool = False
    revoked_at: float | None = None
    revoked_reason: str | None = None

    def is_live(self, now: float | None = None) -> bool:
        return self.status == "active" and (now or time.time()) < self.expires_at


class LeaseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_id: str
    ttl_s: int | None = Field(None, ge=1, le=86400)
    purpose_note: str | None = Field(None, max_length=300)


class AuditEvent(BaseModel):
    id: int | None = None
    ts: float
    kind: str
    decision: Literal["allowed", "denied", "tripped", "info"]
    lease_id: str | None = None
    agent_id: str | None = None
    method: str | None = None
    service: str | None = None
    path: str | None = None
    status_code: int | None = None
    reason: str | None = None
    detail: dict[str, Any] = {}


class CanaryHit(BaseModel):
    ts: float
    lease_id: str | None
    agent_id: str | None
    target: str
    matched: str
    method: str
    trigger_context: str = ""


class BreakGlassRequest(BaseModel):
    request_id: str
    created_at: float
    agent_id: str
    reason: str
    method: HttpMethod
    service: str
    path: str
    status: Literal["pending", "approved", "denied", "claimed"] = "pending"
    decided_at: float | None = None
    lease_id: str | None = None


class BreakGlassCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_id: str
    reason: str = Field(..., min_length=5, max_length=500)
    method: HttpMethod
    service: str = Field(..., pattern=_SERVICE)
    path: str

    @field_validator("path")
    @classmethod
    def _path(cls, v: str) -> str:
        if not v.startswith("/") or re.search(r"\.\.|//|\\|%", v) or "*" in v:
            raise ValueError("break-glass path must be one exact, clean, absolute path")
        return v

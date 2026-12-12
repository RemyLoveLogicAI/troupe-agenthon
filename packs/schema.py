"""Pack schema: Troupe persona packs (spec troupe/1.0) with per-role Turnstile lease policies."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SPEC_VERSION = "troupe/1.0"
HttpMethod = Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
_ENV_NAME = r"^[A-Z_][A-Z0-9_]{0,63}$"
_SERVICE = r"^[a-z][a-z0-9-]{0,31}$"


class RouteRule(BaseModel):
    """One allowed call: exact METHOD + service + path glob ('*' = one segment, '**' = any depth)."""
    model_config = ConfigDict(extra="forbid")
    method: HttpMethod
    service: str = Field(..., pattern=_SERVICE)
    path: str

    @field_validator("method", mode="before")
    @classmethod
    def _upper(cls, v: Any) -> Any:
        return v.upper() if isinstance(v, str) else v

    @field_validator("path")
    @classmethod
    def _path(cls, v: str) -> str:
        if not v.startswith("/") or ".." in v or "//" in v or "\\" in v:
            raise ValueError(f"route path must be absolute and clean, got {v!r}")
        return v


class LeasePolicy(BaseModel):
    """What a role may do while it holds a lease. Bound per cast member in the pack."""
    model_config = ConfigDict(extra="forbid")
    purpose: str = Field(..., min_length=3, max_length=300)
    ttl_s: int = Field(60, ge=1, le=86400)
    max_calls: int = Field(10, ge=1, le=10000)
    secret_ref: str = Field(..., min_length=5)
    service_account_env: str = Field("OP_SERVICE_ACCOUNT_TOKEN", pattern=_ENV_NAME)
    auth_scheme: Literal["Bearer", "token"] = "Bearer"
    routes: list[RouteRule] = Field(..., min_length=1)
    canary_routes: list[str] = []

    @property
    def secret_configured(self) -> bool:
        """False while the pack still holds the op://<vault-id>/<item-id>/... placeholder."""
        return self.secret_ref.startswith("op://") and "<" not in self.secret_ref

    @field_validator("secret_ref")
    @classmethod
    def _ref(cls, v: str) -> str:
        if not v.startswith("op://"):
            raise ValueError("secret_ref must be an op:// secret reference")
        return v

    @field_validator("canary_routes")
    @classmethod
    def _canary(cls, v: list[str]) -> list[str]:
        for p in v:
            if not p.startswith("/"):
                raise ValueError(f"canary route must be absolute, got {p!r}")
        return v


class RoleSpec(BaseModel):
    """Troupe functional job with a typed task-channel contract."""
    name: str
    description: str = ""
    instructions: str
    contract: dict[str, str]

    @field_validator("contract")
    @classmethod
    def _types(cls, v: dict[str, str]) -> dict[str, str]:
        ok = {"string", "list", "number", "object", "boolean"}
        if not v:
            raise ValueError("contract must declare at least one field")
        for k, t in v.items():
            if t not in ok and not t.startswith("enum:"):
                raise ValueError(f"contract field '{k}' has unknown type '{t}'")
        return v


class Role(BaseModel):
    """A Troupe cast card plus an optional Turnstile lease policy (no policy = no egress)."""
    agent_id: str = Field(..., pattern=r"^[a-z][a-z0-9_-]{0,31}$")
    character: str
    role: str
    also_plays: list[str] = []
    emoji: str = ""
    color: str | None = None
    archetype: str
    voice: str
    quirks: list[str] = []
    catchphrases: list[str] = []
    scheme_style: str = ""
    work_style: str = ""
    turnstile: LeasePolicy | None = None


class GraphSpec(BaseModel):
    flow: list[str] = Field(..., min_length=1)
    finale: str | None = None
    finale_role: str = "showrunner"


class PackPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    canary_routes: list[str] = []


class Pack(BaseModel):
    """A Troupe persona pack (spec troupe/1.0). Troupe ignores the extra 'turnstile' keys."""
    spec: str = SPEC_VERSION
    pack_id: str = Field(..., pattern=r"^[a-z0-9][a-z0-9-]{1,63}$")
    title: str
    version: str = "1.0.0"
    author: str = ""
    source_ip: str = ""
    license: Literal["original", "licensed", "public-domain", "parody", "private-demo"] = "original"
    content_rating: Literal["G", "PG", "PG-13", "R"] = "PG-13"
    global_guardrails: list[str] = []
    flavor: int = Field(2, ge=0, le=3)
    memory: Literal["user", "project", "local", "none"] = "project"
    roles: dict[str, RoleSpec] = {}
    cast: list[Role] = Field(..., min_length=1)
    graph: GraphSpec
    turnstile: PackPolicy = PackPolicy()

    @field_validator("spec")
    @classmethod
    def _spec(cls, v: str) -> str:
        if not v.startswith("troupe/"):
            raise ValueError("spec must be troupe/<version>")
        return v

    @model_validator(mode="after")
    def _wire(self) -> Pack:
        ids = [c.agent_id for c in self.cast]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate agent_id in cast")
        refs = list(self.graph.flow) + ([self.graph.finale] if self.graph.finale else [])
        for r in refs:
            if r not in ids:
                raise ValueError(f"graph references unknown agent '{r}'")
        for c in self.cast:
            if self.roles and c.role not in self.roles:
                raise ValueError(f"cast '{c.agent_id}' plays unknown role '{c.role}'")
        return self

    def member(self, agent_id: str) -> Role:
        for c in self.cast:
            if c.agent_id == agent_id:
                return c
        raise KeyError(agent_id)

    def all_canary_routes(self, role: Role | None = None) -> list[str]:
        routes = list(self.turnstile.canary_routes)
        members = [role] if role else self.cast
        for m in members:
            if m and m.turnstile:
                routes += [r for r in m.turnstile.canary_routes if r not in routes]
        return routes



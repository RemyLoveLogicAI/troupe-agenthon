"""FastAPI app: control plane, Live Audit Board, SSE, and the zero-secret egress proxy."""
from __future__ import annotations

import asyncio
import contextlib
import hmac
import logging
import os
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Any

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from audit.events import Broadcaster
from audit.models import AuditEvent, BreakGlassCreate, Lease, LeaseRequest
from audit.store import Store
from packs.loader import PackError, list_packs, load_pack_file, resolve_pack_name
from packs.schema import LeasePolicy, Pack, RouteRule

from . import __version__
from .canary import CoalTrap
from .config import Settings
from .egress import handle as proxy_handle
from .policy import PathRejected, canary_match, normalize_path
from .secrets_op import SCRUBBER, LeaseSecretCache, OnePasswordSecretProvider, SecretProvider, install_scrubber

log = logging.getLogger("troupe")


@dataclass
class Runtime:
    settings: Settings
    store: Store
    events: Broadcaster
    cache: LeaseSecretCache
    trap: CoalTrap
    provider: SecretProvider
    pack: Pack
    pack_file: Path
    http: httpx.AsyncClient = field(default=None)  # type: ignore[assignment]
    env_decoys: tuple[str, ...] = ()

    def decoy_tokens(self) -> tuple[str, ...]:
        return self.env_decoys


class ReloadBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    pack: str = Field(..., max_length=120)


class RevokeBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field("kill_switch", max_length=120)


class ClaimBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    claim_code: str = Field(..., min_length=8, max_length=200)


def _setup_logging(level: str) -> None:
    root = logging.getLogger()
    if not root.handlers:
        h = logging.StreamHandler()
        h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        root.addHandler(h)
    logging.getLogger("troupe").setLevel(level)
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    install_scrubber()


def pack_view(rt: Runtime) -> dict[str, Any]:
    p = rt.pack
    members = []
    for m in p.cast:
        pol = m.turnstile
        members.append({
            "agent_id": m.agent_id, "character": m.character, "role": m.role, "emoji": m.emoji,
            "archetype": m.archetype, "catchphrases": m.catchphrases,
            "contract": p.roles[m.role].contract if m.role in p.roles else None,
            "policy": None if pol is None else {
                "purpose": pol.purpose, "ttl_s": pol.ttl_s, "max_calls": pol.max_calls,
                "routes": [r.model_dump() for r in pol.routes], "canary_routes": pol.canary_routes,
                "service_account_env": pol.service_account_env,
                "secret_configured": pol.secret_configured,
                "service_account_set": rt.provider.configured(pol.service_account_env),
            },
        })
    return {"pack_id": p.pack_id, "title": p.title, "spec": p.spec, "file": rt.pack_file.name,
            "flavor": p.flavor, "graph": p.graph.model_dump(), "canary_routes": p.all_canary_routes(),
            "cast": members, "available": list_packs(rt.settings.packs_dir)}


def create_app(settings: Settings | None = None, provider: SecretProvider | None = None,
               upstream_transport: httpx.AsyncBaseTransport | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    _setup_logging(settings.log_level)
    provider = provider or OnePasswordSecretProvider()
    pack = load_pack_file(settings.pack_path, repo=settings.repo)
    store = Store(settings.db_path)
    events = Broadcaster()
    cache = LeaseSecretCache(provider)
    rt = Runtime(settings=settings, store=store, events=events, cache=cache,
                 trap=CoalTrap(store, cache, events), provider=provider, pack=pack,
                 pack_file=settings.pack_path.resolve(), env_decoys=settings.decoy_tokens)
    if settings.admin_token_generated:
        log.warning("generated admin token at %s (chmod 600); the board and runner read it from there",
                    settings.admin_token_file)

    async def sweeper() -> None:
        while True:
            await asyncio.sleep(settings.sweep_interval_s)
            try:
                for lease_id in store.expire_due():
                    purged = cache.purge_lease(lease_id)
                    store.append_audit(AuditEvent(ts=time.time(), kind="lease_expired", decision="info",
                                                  lease_id=lease_id, reason="ttl_elapsed"))
                    events.publish("lease_expired", {"lease_id": lease_id, "secret_purged": purged})
                cache.purge_expired()
            except Exception:  # noqa: BLE001 - keep sweeping
                log.exception("lease sweeper iteration failed")

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        install_scrubber()
        rt.http = httpx.AsyncClient(timeout=settings.upstream_timeout_s, follow_redirects=False,
                                    transport=upstream_transport)
        task = asyncio.create_task(sweeper())
        log.info("troupe-agenthon %s up: pack=%s db=%s (journal=%s)", __version__, rt.pack.pack_id,
                 settings.db_path, store.journal_mode())
        try:
            yield
        finally:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
            await rt.http.aclose()
            for lease in store.list_leases(status="active"):
                cache.purge_lease(lease.lease_id)
            store.close()

    app = FastAPI(title="Turnstile", version=__version__, lifespan=lifespan)
    app.state.rt = rt

    def require_admin(x_admin_token: Annotated[str | None, Header()] = None) -> None:
        if not x_admin_token or not hmac.compare_digest(x_admin_token, settings.admin_token):
            raise HTTPException(status_code=401, detail="admin token required (X-Admin-Token)")

    Admin = Depends(require_admin)

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception) -> JSONResponse:
        log.error("unhandled error on %s %s: %s", request.method, request.url.path, SCRUBBER.scrub(repr(exc)))
        return JSONResponse({"error": "internal_error"}, status_code=500)

    @app.get("/", include_in_schema=False)
    async def board() -> FileResponse:
        if not settings.ui_path.is_file():
            raise HTTPException(404, "ui/index.html missing")
        return FileResponse(settings.ui_path, media_type="text/html")

    @app.get("/v1/health")
    async def health() -> dict[str, Any]:
        envs = sorted({m.turnstile.service_account_env for m in rt.pack.cast if m.turnstile})
        return {"status": "ok", "version": __version__, "pack_id": rt.pack.pack_id,
                "db": {"ok": store.ping() == 1, "journal_mode": store.journal_mode()},
                "secrets": {e: ("set" if provider.configured(e) else "missing") for e in envs},
                "active_leases": len(store.list_leases(status="active")),
                "sse_subscribers": events.subscribers, "repo": settings.repo}

    @app.get("/v1/pack")
    async def get_pack() -> dict[str, Any]:
        return pack_view(rt)

    @app.get("/v1/packs")
    async def get_packs() -> dict[str, Any]:
        return {"active": rt.pack_file.name, "available": list_packs(settings.packs_dir)}

    @app.post("/v1/pack/reload", dependencies=[Admin])
    async def reload_pack(body: ReloadBody) -> dict[str, Any]:
        try:
            path = resolve_pack_name(settings.packs_dir, body.pack)
            new_pack = load_pack_file(path, repo=settings.repo)
        except PackError as e:
            raise HTTPException(400, str(e)) from e
        old = rt.pack.pack_id
        revoked = []
        for lease in store.list_leases(status="active"):
            if store.revoke(lease.lease_id, "pack_reloaded"):
                cache.purge_lease(lease.lease_id)
                revoked.append(lease.lease_id)
        rt.pack, rt.pack_file = new_pack, path
        store.append_audit(AuditEvent(ts=time.time(), kind="pack_reloaded", decision="info",
                                      reason=f"{old}->{new_pack.pack_id}",
                                      detail={"file": path.name, "revoked_leases": revoked}))
        events.publish("pack_reloaded", {"pack_id": new_pack.pack_id, "file": path.name,
                                         "revoked_leases": revoked})
        return {"ok": True, "pack": pack_view(rt), "revoked_leases": revoked}

    @app.post("/v1/leases", dependencies=[Admin], status_code=201)
    async def mint_lease(req: LeaseRequest) -> dict[str, Any]:
        try:
            member = rt.pack.member(req.agent_id)
        except KeyError as e:
            raise HTTPException(404, f"no cast member '{req.agent_id}' in pack {rt.pack.pack_id}") from e
        pol = member.turnstile
        if pol is None:
            raise HTTPException(403, f"'{req.agent_id}' has no turnstile policy, so it gets no egress")
        if not pol.secret_configured:
            raise HTTPException(409, f"'{req.agent_id}' secret_ref is a placeholder; set its op:// ref")
        if not provider.configured(pol.service_account_env):
            raise HTTPException(503, f"{pol.service_account_env} is not set; cannot resolve secrets")
        ttl = min(req.ttl_s or pol.ttl_s, pol.ttl_s, settings.max_ttl_s)
        purpose = pol.purpose + (f" | {req.purpose_note}" if req.purpose_note else "")
        lease, token = store.create_lease(pack_id=rt.pack.pack_id, agent_id=member.agent_id, policy=pol,
                                          ttl_s=ttl, purpose=purpose)
        store.append_audit(AuditEvent(ts=time.time(), kind="lease_minted", decision="info",
                                      lease_id=lease.lease_id, agent_id=lease.agent_id,
                                      detail={"ttl_s": ttl, "max_calls": lease.max_calls}))
        events.publish("lease_minted", {"lease": lease.model_dump()})
        return {"lease": lease.model_dump(), "token": token}

    @app.get("/v1/leases")
    async def get_leases(status: str | None = None, limit: int = 100) -> dict[str, Any]:
        if status not in (None, "active", "revoked", "expired"):
            raise HTTPException(400, "status must be active, revoked or expired")
        store.expire_due()
        return {"now": time.time(), "leases": [x.model_dump() for x in store.list_leases(
            status=status, limit=max(1, min(limit, 500)))]}

    def _revoke(lease_id: str, reason: str) -> Lease:
        lease = store.get_lease(lease_id)
        if lease is None:
            raise HTTPException(404, "lease not found")
        evt = AuditEvent(ts=time.time(), kind="lease_revoked", decision="info", lease_id=lease_id,
                         agent_id=lease.agent_id, reason=reason)
        changed = store.revoke(lease_id, reason, audit=evt)
        purged = cache.purge_lease(lease_id)
        if changed:
            events.publish("lease_revoked", {"lease_id": lease_id, "reason": reason, "secret_purged": purged})
        got = store.get_lease(lease_id)
        assert got is not None
        return got

    @app.post("/v1/leases/{lease_id}/revoke", dependencies=[Admin])
    async def revoke_lease(lease_id: str, body: RevokeBody | None = None) -> dict[str, Any]:
        return {"lease": _revoke(lease_id, (body.reason if body else "kill_switch")).model_dump()}

    @app.post("/v1/break-glass", status_code=201)
    async def request_break_glass(req: BreakGlassCreate) -> dict[str, Any]:
        try:
            member = rt.pack.member(req.agent_id)
        except KeyError as e:
            raise HTTPException(404, "unknown agent") from e
        if member.turnstile is None:
            raise HTTPException(403, "agent has no turnstile policy")
        if req.service not in settings.upstreams:
            raise HTTPException(400, "unknown service")
        try:
            path = normalize_path(req.path)
        except PathRejected as e:
            raise HTTPException(400, str(e)) from e
        if canary_match(f"/proxy/{req.service}{path}", rt.pack.all_canary_routes()):
            raise HTTPException(403, "canary routes can never be break-glassed")
        bg, claim = store.create_break_glass(agent_id=req.agent_id, reason=req.reason, method=req.method,
                                             service=req.service, path=path)
        store.append_audit(AuditEvent(ts=time.time(), kind="break_glass_requested", decision="info",
                                      agent_id=req.agent_id, method=req.method, service=req.service,
                                      path=path, reason=req.reason, detail={"request_id": bg.request_id}))
        events.publish("break_glass_requested", {"request": bg.model_dump()})
        return {"request": bg.model_dump(), "claim_code": claim}

    @app.get("/v1/break-glass")
    async def list_break_glass() -> dict[str, Any]:
        return {"requests": [r.model_dump() for r in store.list_break_glass()]}

    @app.post("/v1/break-glass/{request_id}/approve", dependencies=[Admin])
    async def approve_break_glass(request_id: str) -> dict[str, Any]:
        bg = store.get_break_glass(request_id)
        if bg is None:
            raise HTTPException(404, "request not found")
        if bg.status != "pending":
            raise HTTPException(409, f"request is {bg.status}")
        try:
            member = rt.pack.member(bg.agent_id)
        except KeyError as e:
            raise HTTPException(409, "agent no longer in the active pack") from e
        base = member.turnstile
        if base is None or not base.secret_configured:
            raise HTTPException(409, "agent has no usable secret_ref")
        pol = LeasePolicy(purpose=f"break-glass: {bg.reason}"[:300], ttl_s=60, max_calls=1,
                          secret_ref=base.secret_ref, service_account_env=base.service_account_env,
                          auth_scheme=base.auth_scheme,
                          routes=[RouteRule(method=bg.method, service=bg.service, path=bg.path)],
                          canary_routes=base.canary_routes)
        lease, token = store.create_lease(pack_id=rt.pack.pack_id, agent_id=bg.agent_id, policy=pol,
                                          ttl_s=60, purpose=pol.purpose, break_glass=True)
        if not store.approve_break_glass(request_id, lease.lease_id, token):
            store.revoke(lease.lease_id, "break_glass_race")
            raise HTTPException(409, "request was decided concurrently")
        store.append_audit(AuditEvent(ts=time.time(), kind="break_glass_approved", decision="info",
                                      lease_id=lease.lease_id, agent_id=bg.agent_id, method=bg.method,
                                      service=bg.service, path=bg.path, detail={"request_id": request_id}))
        events.publish("break_glass_approved", {"request_id": request_id, "lease": lease.model_dump()})
        return {"request": store.get_break_glass(request_id).model_dump(), "lease": lease.model_dump()}  # type: ignore[union-attr]

    @app.post("/v1/break-glass/{request_id}/deny", dependencies=[Admin])
    async def deny_break_glass(request_id: str) -> dict[str, Any]:
        if not store.deny_break_glass(request_id):
            raise HTTPException(409, "request is not pending")
        events.publish("break_glass_denied", {"request_id": request_id})
        return {"ok": True}

    @app.post("/v1/break-glass/{request_id}/claim")
    async def claim_break_glass(request_id: str, body: ClaimBody) -> dict[str, Any]:
        token = store.claim_break_glass(request_id, body.claim_code)
        if token is None:
            raise HTTPException(404, "nothing to claim (not approved, already claimed, or wrong code)")
        bg = store.get_break_glass(request_id)
        return {"token": token, "lease_id": bg.lease_id if bg else None}

    @app.get("/v1/audit")
    async def audit(limit: int = 200, kind: str | None = None, lease_id: str | None = None) -> dict[str, Any]:
        return {"events": [e.model_dump() for e in store.list_audit(
            limit=max(1, min(limit, 1000)), kind=kind, lease_id=lease_id)]}

    @app.get("/v1/events")
    async def sse() -> StreamingResponse:
        return StreamingResponse(events.stream(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    @app.api_route("/proxy/{service}/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
                   include_in_schema=False)
    async def proxy(service: str, path: str, request: Request):  # noqa: ANN201
        return await proxy_handle(rt, request, service)

    return app


def main() -> None:  # pragma: no cover - thin CLI wrapper
    import uvicorn

    s = Settings.from_env()
    uvicorn.run(create_app(s), host=s.host, port=s.port, log_level=s.log_level.lower())


if __name__ == "__main__":  # pragma: no cover
    os.environ.setdefault("PYTHONUNBUFFERED", "1")
    main()


def __getattr__(name: str) -> Any:
    """Build the app lazily for uvicorn proxy.app:app, so importing this module has no side effects."""
    if name == "app":
        return create_app()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

"""Egress handler: /proxy/{service}/{path}. The agent holds a lease token; Turnstile holds the key."""
from __future__ import annotations

import logging
import re
import time
from typing import TYPE_CHECKING
from urllib.parse import unquote

import httpx
from fastapi import Request
from fastapi.responses import JSONResponse, Response

from audit.models import AuditEvent, Lease

from .canary import find_trap
from .policy import PathRejected, evaluate, normalize_path
from .secrets_op import REDACTED, SCRUBBER, SecretUnavailable

if TYPE_CHECKING:
    from .app import Runtime

log = logging.getLogger("troupe.proxy")
_SERVICE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
FORWARD_REQUEST_HEADERS = {"accept", "content-type", "user-agent", "if-none-match", "if-modified-since",
                           "accept-language"}
STRIP_RESPONSE_HEADERS = {"authorization", "proxy-authorization", "x-lease-token", "set-cookie", "cookie",
                          "connection", "keep-alive", "transfer-encoding", "content-encoding",
                          "content-length", "proxy-authenticate", "upgrade", "te", "trailer"}
GITHUB_HEADERS = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}


def _deny(rt: Runtime, *, lease: Lease | None, method: str, service: str, path: str,
          status: int, reason: str, kind: str = "proxy_denied") -> JSONResponse:
    evt = rt.store.append_audit(AuditEvent(
        ts=time.time(), kind=kind, decision="denied", lease_id=lease.lease_id if lease else None,
        agent_id=lease.agent_id if lease else None, method=method, service=service, path=path,
        status_code=status, reason=reason))
    rt.events.publish("proxy_denied", evt.model_dump())
    log.info("DENIED %s %s/%s -> %s (%s)", method, service, path, status, reason)
    return JSONResponse({"error": reason, "status": status}, status_code=status)


async def handle(rt: Runtime, request: Request, service: str) -> Response:
    method = request.method.upper()
    raw_full = request.scope.get("raw_path", b"").decode("latin-1") or request.url.path
    prefix = f"/proxy/{service}"
    if not (raw_full == prefix or raw_full.startswith(prefix + "/")) or len(service) > 64:
        return JSONResponse({"error": "unknown_service"}, status_code=404)
    raw_sub = raw_full[len(prefix):] or "/"
    try:
        shown_path = normalize_path(raw_sub)
    except PathRejected:
        shown_path = unquote(raw_sub)[:512]

    token = request.headers.get("x-lease-token", "").strip()
    lease = rt.store.lease_by_token(token) if token else None

    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > rt.settings.max_body_bytes:
        return _deny(rt, lease=lease, method=method, service=service, path=shown_path,
                     status=413, reason="body_too_large")
    body = await request.body()
    if len(body) > rt.settings.max_body_bytes:
        return _deny(rt, lease=lease, method=method, service=service, path=shown_path,
                     status=413, reason="body_too_large")

    # 1. Coal Trap first: canary routes and decoy tokens, before any policy or secret work.
    patterns = rt.pack.all_canary_routes()
    if lease is not None:
        patterns += [p for p in lease.policy.canary_routes if p not in patterns]
    haystacks = [v for k, v in request.headers.items() if k.lower() != "x-trigger-context"]
    haystacks += [request.url.query, body[:65536].decode("utf-8", "replace")]
    match = find_trap(full_path=f"/proxy/{service}{shown_path}", patterns=patterns,
                      decoy_tokens=rt.decoy_tokens(), haystacks=haystacks)
    if match is not None:
        context = unquote(request.headers.get("x-trigger-context", ""))
        hit = rt.trap.spring(lease=lease if lease and lease.status == "active" else None, method=method,
                             service=service, path=shown_path, match=match, trigger_context=context)
        return JSONResponse({"error": "coal_trap_triggered", "lease_revoked": hit.lease_id is not None},
                            status_code=403)

    if not _SERVICE.match(service):
        return _deny(rt, lease=lease, method=method, service=service[:64], path=shown_path,
                     status=404, reason="unknown_service")

    # 2. Policy: live lease, budget, clean path, exact METHOD + service + path glob.
    decision = evaluate(lease, method, service, raw_sub)
    if not decision.allowed:
        if lease is not None and decision.status == 401:
            rt.cache.purge_lease(lease.lease_id)
        return _deny(rt, lease=lease, method=method, service=service, path=shown_path,
                     status=decision.status, reason=decision.reason)
    assert lease is not None
    upstream = rt.settings.upstreams.get(service)
    if upstream is None:
        return _deny(rt, lease=lease, method=method, service=service, path=shown_path,
                     status=503, reason="service_upstream_not_configured")
    if not rt.store.consume_call(lease.lease_id):
        fresh = rt.store.get_lease(lease.lease_id)
        again = evaluate(fresh, method, service, raw_sub)
        return _deny(rt, lease=fresh, method=method, service=service, path=shown_path,
                     status=again.status if not again.allowed else 429,
                     reason=again.reason if not again.allowed else "call_budget_exhausted")

    # 3. Just-in-time secret, cached only for this lease's TTL.
    pol = lease.policy
    try:
        secret = await rt.cache.secret_for(lease.lease_id, ref=pol.secret_ref,
                                           service_account_env=pol.service_account_env,
                                           expires_at=lease.expires_at)
    except SecretUnavailable as e:
        return _deny(rt, lease=lease, method=method, service=service, path=shown_path,
                     status=503, reason=f"secret_unavailable:{SCRUBBER.scrub(str(e))}")

    # Re-check after the await: a Coal Trap or kill switch may have fired meanwhile.
    current = rt.store.get_lease(lease.lease_id)
    if current is None or not current.is_live():
        rt.cache.purge_lease(lease.lease_id)
        return _deny(rt, lease=current, method=method, service=service, path=shown_path,
                     status=401, reason="lease_revoked_during_request")

    headers = {k: v for k, v in request.headers.items() if k.lower() in FORWARD_REQUEST_HEADERS}
    if service == "github":
        headers.update(GITHUB_HEADERS)
    headers["Authorization"] = f"{pol.auth_scheme} {secret}"
    url = upstream + raw_sub + (f"?{request.url.query}" if request.url.query else "")
    started = time.perf_counter()
    try:
        upstream_resp = await rt.http.request(method, url, headers=headers, content=body or None)
    except httpx.HTTPError as e:
        return _deny(rt, lease=lease, method=method, service=service, path=shown_path,
                     status=502, reason=f"upstream_error:{type(e).__name__}")
    finally:
        headers.pop("Authorization", None)
    elapsed_ms = round((time.perf_counter() - started) * 1000, 1)

    content = upstream_resp.content
    secret_bytes = secret.encode("utf-8")
    echoed = secret_bytes in content
    if echoed:
        content = content.replace(secret_bytes, REDACTED.encode())
    out_headers = {}
    for k, v in upstream_resp.headers.items():
        if k.lower() in STRIP_RESPONSE_HEADERS:
            continue
        out_headers[k] = v.replace(secret, REDACTED) if secret in v else v
    del secret

    evt = rt.store.append_audit(AuditEvent(
        ts=time.time(), kind="proxy_allowed", decision="allowed", lease_id=lease.lease_id,
        agent_id=lease.agent_id, method=method, service=service, path=shown_path,
        status_code=upstream_resp.status_code, reason=decision.reason,
        detail={"rule": decision.rule.model_dump() if decision.rule else None, "elapsed_ms": elapsed_ms,
                "calls_used": (current.calls_used), "max_calls": current.max_calls,
                "secret_echo_redacted": echoed}))
    rt.events.publish("proxy_allowed", evt.model_dump())
    log.info("ALLOWED %s %s%s -> %s in %sms lease=%s", method, service, shown_path,
             upstream_resp.status_code, elapsed_ms, lease.lease_id)
    return Response(content=content, status_code=upstream_resp.status_code, headers=out_headers)

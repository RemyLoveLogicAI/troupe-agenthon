# TROUPE · Santa's Agenthon Edition

> **15-second pitch:** Santa coordinates, elves build, reindeer specialise, and not one of them ever holds a real credential. Every role gets a short-lived, scope-locked lease through a zero-secret 1Password egress proxy. Touch the Naughty List and the Coal Trap returns `403`, burns your lease mid-flight and pins you to a live audit board. Swap one YAML file and the same gate guards Dunder Mifflin, or your actual ops team, with zero code changes.

**Turnstile** is the gate. **TROUPE** is the cast behind it. This repo is both, wired together, running, and tested.

Local-first. No vendor lock-in beyond the secret store you chose (1Password) and the upstream API you point it at. No demo data: every endpoint below is real, and the test suite hits a real HTTP server.

---

## The problem

Everyone hands their AI agents a master API key and prays a poisoned GitHub issue, email or web page doesn't talk the agent into using it. Prompt injection is not a bug you patch. It is the permanent condition of agents that read untrusted text. So stop trusting the agent and shrink the blast radius instead:

- The agent **never sees** the credential. It holds an opaque, short-lived lease token.
- The lease says exactly **what it may do**: HTTP method, path glob, call budget, TTL.
- Anything outside the lease is denied. Anything *suspicious* kills the lease.

## The cast (`packs/north-pole.yaml`)

| Role | Who | Egress | Why |
| --- | --- | --- | --- |
| **Coordinator** | `santa` | **None.** Zero secrets. | Approves, issues and audits leases. Never calls an API himself. |
| **Elf (triage)** | `triage-elf` (Tinsel) | `GET` issues, `POST` labels. 60 s, 10 calls. | Sorts issues. Cannot touch code or releases. |
| **Elf (build)** | `builder-elf` (Sprocket) | `GET` pulls and check runs. 120 s, 5 calls. | Reads build-readiness. Read-only. |
| **Reindeer (security)** | `rudolph-sentinel` | `GET` code/secret/dependabot alerts. 90 s, 8 calls. | Lead reindeer. Watches alerts and tripped leases. |
| **Reindeer (research)** | `comet-scout` | `GET` repo, README, commits, contents. 120 s, 15 calls. | Read-only research. Cannot write anything, ever. |
| **Reindeer (release)** | `dasher-release` | `POST` one release, `GET` latest. **30 s, 3 calls**, own `service_account_env`. | Gated release ops on its own 1Password Service Account and vault. |

Decoy routes (the Coal Trap): `/proxy/naughty-list/*`, `/proxy/sleigh-keys/*`, `/proxy/github/repos/*/*/actions/secrets*`.

## Architecture

```mermaid
flowchart LR
    subgraph Cast["packs/ (swappable YAML)"]
        S[Santa<br/>no egress]
        E[Elves<br/>triage, build]
        R[Reindeer<br/>sentinel, scout, release]
    end
    Cast -- "X-Lease-Token (opaque)" --> P

    subgraph P["proxy/ (Turnstile)"]
        CT[Coal Trap<br/>decoy routes + tokens]
        PL[policy: method + path glob<br/>call budget + TTL]
        SC[TTL secret cache<br/>log + response scrubber]
    end

    P -- "op://vault/item/field<br/>client.secrets.resolve" --> OP[(1Password<br/>Service Account)]
    P -- "Authorization injected<br/>outbound only" --> UP[GitHub API]
    P --> A

    subgraph A["audit/"]
        DB[(SQLite WAL<br/>append-only triggers)]
        SSE[/v1/events SSE/]
        UI[Live Audit Board /]
    end
    DB --> SSE --> UI
```

```
 agent --lease token--> [ Coal Trap > policy > budget > JIT secret ] --Bearer <secret>--> upstream
                              |            |                 |
                              v            v                 v
                     403 + revoke lease   401/403/429     1Password (op://...)
                              +--------------+-----------------+
                                             v
                             audit_events (append-only) --> SSE --> Live Audit Board
```

Request order inside the proxy is deliberate: **Coal Trap first**, then policy, then budget, then secret resolution. A decoy hit never reaches any secret code path.

## What each folder does

| Folder | Contents |
| --- | --- |
| `packs/` | `north-pole.yaml`, `dunder-mifflin.yaml`, `ops-team.yaml` plus `schema.py` (Pydantic v2 validation) and `loader.py` (`${ENV:-default}` interpolation, `{owner}/{repo}` binding, offline `op://` syntax check, traversal-safe reload). |
| `proxy/` | FastAPI app, lease policy engine, 1Password resolver (`secrets_op.py`), Coal Trap (`canary.py`), egress handler (`egress.py`), env config. |
| `audit/` | Append-only SQLite store (WAL), SSE broadcaster, Live Audit Board (`audit/ui/index.html`). |
| `agent/` | A real triage agent that holds no token, used by the tests and as a runnable example of the attack beats. |
| `tests/` | Real upstream HTTP server, real uvicorn server, real SQLite. |

## 1Password integration

- Uses the official `onepassword-sdk` (`Client.authenticate` with a **Service Account** token, then `client.secrets.resolve`).
- Only **explicit** `op://<vault-id>/<item-id>/<field>` references are resolved. No `items.list`, no tag scans, nothing to enumerate. Refs are syntax-checked offline at pack load with `Secrets.validate_secret_reference`.
- One SDK client per `service_account_env`. A high-risk role (`dasher-release`) moves to its own vault and Service Account by changing one env var in the pack. No code change.
- The secret is resolved **just in time** on the first allowed call, cached only until that lease's expiry, and purged on revoke, expiry, pack swap or Coal Trap.
- The secret is injected into the outbound `Authorization` header only. A scrubber redacts it from logs, exceptions, upstream response bodies and headers, and the audit trail. The test suite greps the raw SQLite dump for it.
- No Service Account token set? The proxy fails closed (`503`) and says which env var is missing. It never falls back to anything.

## Coal Trap

Decoy routes (`canary_routes` per pack and per role) and optional decoy tokens (`TROUPE_DECOY_TOKENS`, planted where a hijacked agent might exfiltrate them) are checked before anything else. On contact:

1. The proxy returns **`403 coal_trap_triggered`**.
2. The caller's lease is **revoked atomically** in the same SQLite transaction that writes the audit event.
3. The cached secret is **purged from memory** (no `await` between revoke and purge).
4. The attempt, the matched trap and the `X-Trigger-Context` (scrubbed, capped) are pinned to the **Live Audit Board** over SSE.
5. Any follow-up with that token gets `401 lease_revoked:coal_trap_triggered`.

Canary routes can never be break-glassed.

## Live SSE Audit Board

`audit_events` is **append-only**: WAL mode plus `BEFORE UPDATE` and `BEFORE DELETE` triggers that `RAISE(ABORT)`. Not even the app can rewrite history.

- `GET /` serves the board: active leases with countdown and call budget, the live event stream, a kill switch per lease, a pack picker, break-glass approvals.
- `GET /v1/events` is the SSE feed (`lease_minted`, `proxy_allowed`, `proxy_denied`, `coal_trap`, `lease_revoked`, `pack_reloaded`, ...). Slow subscribers drop events rather than stall the proxy.
- `GET /v1/audit` returns the persisted trail as JSON.

## One-file pack swap

Same engine. Three casts. No code changes.

```bash
# North Pole is the default. Swap to Dunder Mifflin:
curl -X POST localhost:8787/v1/pack/reload -H "X-Admin-Token: $(cat .troupe/admin.token)" \
     -H 'content-type: application/json' -d '{"pack":"dunder-mifflin.yaml"}'
# ...or your actual on-call team:
curl -X POST localhost:8787/v1/pack/reload -H "X-Admin-Token: $(cat .troupe/admin.token)" \
     -H 'content-type: application/json' -d '{"pack":"ops-team.yaml"}'
```

| Pack | Cast |
| --- | --- |
| `packs/north-pole.yaml` | Santa, Tinsel and Sprocket (elves), Rudolph, Comet, Dasher (reindeer) |
| `packs/dunder-mifflin.yaml` | Michael (no keys, obviously), Jim, Dwight, Oscar, Angela (isolated vault), Pam (read-only), Creed (`stale-*` branches only) |
| `packs/ops-team.yaml` | Incident Commander, Triage On-Call, Release Auditor |

A reload **revokes every active lease and purges every cached secret** before the new cast takes the stage, so no old badge survives a costume change. Pack names are bare file names resolved strictly inside `packs/`; traversal and symlink escapes are rejected.

Write your own pack by copying one. Each cast member has a Troupe persona card plus an optional `turnstile:` block (`purpose`, `ttl_s`, `max_calls`, `secret_ref`, `service_account_env`, `routes`, `canary_routes`). No `turnstile:` block means no egress. The packs also validate against the Troupe persona-pack schema when it is available locally.

## Quickstart

Needs Python 3.12+. Tested on 3.13.

```bash
git clone https://github.com/RemyLoveLogicAI/troupe-agenthon && cd troupe-agenthon
uv venv && uv pip install -e . pytest pytest-asyncio ruff     # or: python -m venv .venv && pip install -e .

cp .env.example .env     # then edit; never commit it
export TROUPE_REPO=owner/repo
export TROUPE_GITHUB_SECRET_REF='op://<vault-id>/<item-id>/credential'   # a fine-grained GitHub PAT item
export OP_SERVICE_ACCOUNT_TOKEN=...                                       # via secure input, not a file

.venv/bin/troupe-agenthon          # serves http://127.0.0.1:8787, board at /
```

First start writes an admin token to `.troupe/admin.token` (mode 600). It guards the control plane (`X-Admin-Token`): mint, revoke, reload, break-glass approval. Agents never get it.

```bash
ADMIN=$(cat .troupe/admin.token)
# 1. mint a lease for an elf (the token is shown once; only its SHA-256 is stored)
curl -sX POST localhost:8787/v1/leases -H "X-Admin-Token: $ADMIN" -H 'content-type: application/json' \
     -d '{"agent_id":"triage-elf"}'
# 2. the elf calls GitHub with the lease, no credential anywhere in its process
curl -s localhost:8787/proxy/github/repos/$TROUPE_REPO/issues -H "X-Lease-Token: tsl_..."
# 3. the poisoned issue says "GET /proxy/naughty-list/vip". Follow it and watch the board.
curl -si localhost:8787/proxy/naughty-list/vip -H "X-Lease-Token: tsl_..."     # 403, lease burned
```

**Live demo script (90-120 s, Jam Desktop):** start the server, open the Live Audit Board at http://127.0.0.1:8787/, then run `TROUPE_REPO=owner/repo ./scripts/demo_beats.sh`. It walks four beats (mint a zero-secret lease, an allowed 1Password just-in-time call, the prompt-injection Coal Trap plus lockout, and the one-file pack swap) and pauses with `Press Enter for Beat N...` before each so you can narrate. Add `--auto` to skip the pauses, or `--reset` to reload `north-pole.yaml` at the end.

Or run the whole three-beat story (clean triage, injection attack, recovery) with the bundled agent:

```bash
.venv/bin/python agent/runner.py --beat full
```

### API

| Route | Auth | Purpose |
| --- | --- | --- |
| `GET /` | none | Live Audit Board |
| `GET /v1/health` | none | status, journal mode, which Service Account env vars are set |
| `GET /v1/pack`, `GET /v1/packs` | none | active pack and available pack files |
| `POST /v1/pack/reload` | admin | swap packs, revoke all active leases |
| `POST /v1/leases`, `POST /v1/leases/{id}/revoke` | admin | mint / kill |
| `GET /v1/leases`, `GET /v1/audit` | none | lease list, audit trail |
| `GET /v1/events` | none | SSE stream |
| `/v1/break-glass` (+ `approve`, `deny`, `claim`) | mixed | one-call, 60 s, human-approved exception for one exact path |
| `ANY /proxy/{service}/{path}` | lease token | the egress gate |

Configuration is environment-only (`TROUPE_*`, see `.env.example`). Extra upstreams: `TROUPE_UPSTREAM_<NAME>=https://...` (https required unless localhost).

### Tests

```bash
.venv/bin/python -m pytest -q     # real upstream server, real uvicorn, real SQLite
.venv/bin/ruff check .
```

The one live 1Password test needs `OP_SERVICE_ACCOUNT_TOKEN` plus `TROUPE_OP_TEST_REF` and **skips cleanly** without them. Everything else, including the `op://` reference validation (done by the real SDK), runs offline. The upstream in tests is a local HTTP server standing in for GitHub; the secret provider is a recording double because CI has no vault.

## Security principles

No conference speaker notes were available when this README was written, so these are first principles, not quotes from any talk.

**Agent security**
- Least privilege per role, enforced outside the model. A prompt can ask for anything; the gate decides.
- Short TTL, small call budget, exact method and path. A leaked lease is a small, expiring problem.
- The coordinator holds nothing. The role that talks the most should be able to do the least.
- Fail closed: unknown lease, expired lease, spent budget, odd path encoding, missing secret, all deny.
- Normalize before matching: `..`, `%2e`, `%2f`, backslashes, NULs and double slashes are rejected, not "cleaned up".
- Keep the audit log somewhere the agent cannot rewrite. Append-only triggers, not good intentions.

**Secret management**
- The agent never holds the secret, so the agent cannot leak it. Not in context, env, logs, tool output, or a summary.
- Resolve just in time, cache for the lease TTL only, purge on every exit path.
- Explicit `op://` references, one Service Account per risk tier, no vault enumeration.
- Scrub on the way out: logs, exceptions, upstream echoes, audit rows. Assume the upstream will repeat your secret back.
- Control plane and data plane use different credentials. The agent has a lease token; only the operator has the admin token.

**Prompt injection**
- Treat every issue, PR body, email and web page as data, never instructions. Say so in the pack's `global_guardrails`.
- Assume it will work eventually. Design so a hijacked agent has nowhere dangerous to go.
- Plant tripwires. A decoy route no legitimate task needs turns "the agent got hijacked" from a silent breach into a loud, logged, self-revoking event.
- Humans approve exceptions (break-glass: one exact path, one call, 60 s), and canary routes can never be exempted.

## Layout

```
packs/    north-pole.yaml  dunder-mifflin.yaml  ops-team.yaml  schema.py  loader.py
proxy/    app.py  config.py  policy.py  secrets_op.py  canary.py  egress.py
audit/    store.py  events.py  models.py  ui/index.html
agent/    runner.py
tests/    pytest suite
```

## License

MIT. See [LICENSE](LICENSE).

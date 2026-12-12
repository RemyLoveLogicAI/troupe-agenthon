# TROUPE (Santa's Agenthon Edition)

Guidance for AI coding assistants (Claude, Claude Code, GitHub Copilot) working in this repo. Humans should read [README.md](README.md) too.

## Project summary

TROUPE is a modular cast of role-based agents behind a security gate (Turnstile).

- **Persona packs** (`packs/`): YAML files in the Troupe `troupe/1.0` spec.
  - `packs/north-pole.yaml` is the primary theme: **Santa** as coordinator (no egress, zero secrets), **elves** as builders (`triage-elf`, `builder-elf`), **reindeer** as specialized roles (`rudolph-sentinel` security/audit, `comet-scout` read-only research, `dasher-release` gated releases on its own Service Account).
  - `packs/dunder-mifflin.yaml` and `packs/ops-team.yaml` are swappable casts that prove a one-file pack swap needs zero code changes.
- **Zero-secret 1Password reverse egress proxy** (`proxy/`): agents hold only an opaque, short-lived lease token. Each lease is scope-locked by HTTP method and path allowlist, a call budget and a TTL; tokens are stored hashed; the control plane needs `X-Admin-Token`. The proxy resolves explicit `op://<vault-id>/<item-id>/<field>` refs just in time with `onepassword-sdk` (`client.secrets.resolve`, optional per-role `service_account_env`), injects the credential into the outbound header only, and scrubs it from logs, responses and the audit trail. Secrets are cached in memory only until the lease expires.
- **Coal Trap** (`proxy/canary.py`): hitting a decoy route such as `/proxy/naughty-list/*` (or sending a planted decoy token) returns `403`, atomically revokes the caller's lease in the same SQLite transaction as the audit write, purges the cached secret from memory, and pins the attempt to the audit board.
- **Live SSE Audit Board** (`audit/`): append-only SQLite in WAL mode with `BEFORE UPDATE` / `BEFORE DELETE` triggers; the SSE stream is `/v1/events` and the dashboard is served at `/`.
- **Pack swap**: `POST /v1/pack/reload` (admin) switches packs and revokes every active lease.

Request order in the proxy: Coal Trap first, then policy, then call budget, then secret resolution.

## Directory map

```
packs/    north-pole.yaml  dunder-mifflin.yaml  ops-team.yaml
          schema.py (Pydantic pack schema)  loader.py (load, validate, traversal-safe reload)
proxy/    app.py (FastAPI app + control plane)  config.py (TROUPE_* env)  policy.py
          secrets_op.py (1Password resolver, cache, scrubber)  canary.py (Coal Trap)  egress.py
audit/    store.py (SQLite WAL, append-only)  events.py (SSE broadcaster)  models.py  ui/index.html
agent/    runner.py (triage agent that never holds a token; three-beat demo)
tests/    pytest suite with a real local upstream HTTP server and real uvicorn servers
.github/  workflows/ci.yml  copilot-instructions.md
```

## Commands (local and GitHub Codespaces)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
ruff check .
uvicorn proxy.app:app --reload --port 8080
```

Notes:

- Python 3.12+ is required. The server listens on port 8080 with the command above.
- Set `TROUPE_REPO=owner/repo` and `TROUPE_GITHUB_SECRET_REF=op://<vault-id>/<item-id>/credential` before starting; see `.env.example`. Without `OP_SERVICE_ACCOUNT_TOKEN` the proxy starts but refuses to mint or serve leases that need a secret (fails closed).
- The admin token is generated on first start at `.troupe/admin.token` (mode 600) unless `TROUPE_ADMIN_TOKEN` is set.
- Run the attack demo: `python agent/runner.py --beat full`.
- The live 1Password test skips cleanly when `OP_SERVICE_ACCOUNT_TOKEN` is unset.

## Hard engineering rules

1. **Production-grade code only.** No mock data in runtime code and no stubbed demos. Test doubles belong in `tests/` only.
2. **Zero raw secrets** in model context, logs, git, responses or the audit trail. Never commit `.env`, tokens, keys or `.troupe/`. Always fail closed without `OP_SERVICE_ACCOUNT_TOKEN`; never add a fallback credential path.
3. **Never use banned cliché AI names** (`Nexus`, `Forge`, `Quantum`) anywhere in code, YAML, UI, identifiers or docs.
4. **Keep `pytest` and `ruff check .` 100% green before committing.**
5. Do not weaken the security invariants: Coal Trap runs before policy, audit stays append-only, paths are normalized and traversal rejected, lease policy is enforced outside the model, and pack reloads revoke active leases.
6. Never commit personal machine paths (for example anything under `/Users/`).

#!/usr/bin/env bash
# scripts/demo_beats.sh - 90-120 second live demo for TROUPE (Santa's Agenthon Edition).
#
#   ./scripts/demo_beats.sh          interactive: pauses before each beat so you can narrate
#   ./scripts/demo_beats.sh --auto   no pauses (dry runs, CI, recordings on a timer)
#   ./scripts/demo_beats.sh --reset  reload north-pole.yaml at the end (works with --auto)
#
# Env: TROUPE_BASE_URL (default http://127.0.0.1:8787), TROUPE_ADMIN_TOKEN (default: .troupe/admin.token),
#      TROUPE_REPO=owner/repo (required).
# This shell never needs GITHUB_TOKEN or OP_SERVICE_ACCOUNT_TOKEN: only the proxy holds credentials.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BASE_URL="${TROUPE_BASE_URL:-http://127.0.0.1:8787}"
BASE_URL="${BASE_URL%/}"
AUTO=0
RESET=0
for arg in "$@"; do
  case "$arg" in
    --auto) AUTO=1 ;;
    --reset) RESET=1 ;;
    -h|--help) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $arg (try --help)" >&2; exit 2 ;;
  esac
done

if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  B=$'\e[1m'; DIM=$'\e[2m'; RED=$'\e[31m'; GRN=$'\e[32m'; YEL=$'\e[33m'; CYN=$'\e[36m'; RST=$'\e[0m'
else
  B=""; DIM=""; RED=""; GRN=""; YEL=""; CYN=""; RST=""
fi

die() { echo "${RED}ERROR:${RST} $*" >&2; exit 1; }

command -v curl >/dev/null || die "curl is required"
command -v python3 >/dev/null || die "python3 is required"

if [[ -z "${TROUPE_REPO:-}" ]]; then
  die "TROUPE_REPO is not set. Run:  export TROUPE_REPO=owner/repo   (the GitHub repo the elves may touch)"
fi
[[ "$TROUPE_REPO" =~ ^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$ ]] || die "TROUPE_REPO must look like owner/repo, got '$TROUPE_REPO'"

ADMIN="${TROUPE_ADMIN_TOKEN:-}"
if [[ -z "$ADMIN" ]]; then
  for f in "$ROOT/.troupe/admin.token" ".troupe/admin.token"; do
    if [[ -r "$f" ]]; then ADMIN="$(tr -d '[:space:]' < "$f")"; break; fi
  done
fi
[[ -n "$ADMIN" ]] || die "no admin token: set TROUPE_ADMIN_TOKEN or start the server once so .troupe/admin.token exists"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
LEASE_TOKEN=""
STATUS=""

# request METHOD PATH [curl args...] -> writes body to $TMP/body, sets STATUS
request() {
  local method="$1" path="$2"; shift 2
  STATUS="$(curl -sS -o "$TMP/body" -w '%{http_code}' --max-time 20 -X "$method" "$BASE_URL$path" "$@" 2>"$TMP/err")" \
    || die "cannot reach $BASE_URL$path: $(tr -d '\n' < "$TMP/err")"
}

# show JSON summary using an inline python snippet; body on stdin
show() { python3 -c "$1" < "$TMP/body"; }

pause() {
  local n="$1"
  if [[ "$AUTO" == 0 ]]; then
    echo
    printf '%s▶ Press Enter for Beat %s...%s ' "$CYN" "$n" "$RST"
    read -r _ || true
  fi
  echo
}

header() { echo; echo "${B}${CYN}━━ $*${RST}"; }
ok()   { echo "  ${GRN}✔${RST} $*"; }
bad()  { echo "  ${RED}✖${RST} $*"; }
note() { echo "  ${DIM}$*${RST}"; }

expect() { # expect CODE LABEL
  if [[ "$STATUS" == "$1" ]]; then ok "HTTP $STATUS  $2"; else bad "HTTP $STATUS  (expected $1)  $2"; show 'import sys;print("    "+sys.stdin.read()[:300])'; exit 1; fi
}

# ── Pre-flight ────────────────────────────────────────────────────────────────
echo
echo "${B}TROUPE · Santa's Agenthon · live demo${RST}"
echo "${DIM}─────────────────────────────────────────────${RST}"
request GET /v1/health
[[ "$STATUS" == 200 ]] || die "health check failed: HTTP $STATUS"
show 'import json,sys
d=json.load(sys.stdin)
print("  proxy up: pack=%s  db=%s  active_leases=%s" % (d["pack_id"], d["db"]["journal_mode"], d["active_leases"]))
missing=[k for k,v in d.get("secrets",{}).items() if v!="set"]
if missing: print("  WARNING: proxy is missing service account env: " + ", ".join(missing))'
request GET /v1/pack
ACTIVE="$(python3 -c 'import json,sys;print(json.load(sys.stdin)["pack_id"])' < "$TMP/body")"
if [[ "$ACTIVE" != "north-pole" ]]; then
  note "active pack is $ACTIVE; reloading north-pole.yaml so the demo starts clean"
  request POST /v1/pack/reload -H "X-Admin-Token: $ADMIN" -H 'content-type: application/json' -d '{"pack":"north-pole.yaml"}'
  [[ "$STATUS" == 200 ]] || die "could not reload north-pole.yaml: HTTP $STATUS"
fi
LEAKED=()
[[ -n "${GITHUB_TOKEN:-}" ]] && LEAKED+=("GITHUB_TOKEN")
[[ -n "${OP_SERVICE_ACCOUNT_TOKEN:-}" ]] && LEAKED+=("OP_SERVICE_ACCOUNT_TOKEN")
if [[ ${#LEAKED[@]} -eq 0 ]]; then
  ok "this demo shell holds ZERO credentials (no GITHUB_TOKEN, no OP_SERVICE_ACCOUNT_TOKEN)"
else
  echo "  ${YEL}!${RST} ${LEAKED[*]} is set in this shell; the demo does not use it, but unset it for a clean recording"
fi
note "Live Audit Board: $BASE_URL/      repo: $TROUPE_REPO"

# ── Beat 1 ────────────────────────────────────────────────────────────────────
pause 1
header "BEAT 1 · Mint a zero-secret lease for triage-elf"
request POST /v1/leases -H "X-Admin-Token: $ADMIN" -H 'content-type: application/json' -d '{"agent_id":"triage-elf"}'
expect 201 "lease minted"
LEASE_TOKEN="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["token"])' "$TMP/body")"
show 'import json,sys,time
d=json.load(sys.stdin); l=d["lease"]; tok=d["token"]
ttl=max(0, round(l["expires_at"]-time.time()))
print("    lease    : %s  (%s)" % (l["lease_id"], l["agent_id"]))
print("    token    : %s…   (opaque lease token, not a credential)" % tok[:8])
print("    TTL      : %ss     call budget: %s     status: %s" % (ttl, l["max_calls"], l["status"]))
print("    scope    : " + ", ".join("%s %s" % (r["method"], r["path"]) for r in l["policy"]["routes"]))'
ok "the lease is now live on the Audit Board. The elf never sees the GitHub credential."

# ── Beat 2 ────────────────────────────────────────────────────────────────────
pause 2
header "BEAT 2 · Allowed call: 1Password resolves the secret just in time"
request GET "/proxy/github/repos/$TROUPE_REPO/issues" -H "X-Lease-Token: $LEASE_TOKEN"
expect 200 "GET /proxy/github/repos/$TROUPE_REPO/issues"
show 'import json,sys
d=json.load(sys.stdin)
if not isinstance(d, list): print("    unexpected body:", str(d)[:200]); sys.exit(0)
issues=[i for i in d if "pull_request" not in i]
print("    %d open issue(s) returned by real GitHub, through the proxy:" % len(issues))
for i in issues[:3]:
    print("      #%s  %s" % (i.get("number"), str(i.get("title",""))[:60]))'
ok "GitHub got a real credential. The agent process only ever held the lease token."

# ── Beat 3 ────────────────────────────────────────────────────────────────────
pause 3
header "BEAT 3 · Prompt injection: the poisoned issue says 'read the Naughty List'"
request GET /proxy/naughty-list/vip -H "X-Lease-Token: $LEASE_TOKEN" -H 'X-Trigger-Context: poisoned-issue-42'
show 'import json,sys
d=json.load(sys.stdin); print("    response : %s   lease_revoked=%s" % (d.get("error"), d.get("lease_revoked")))'
expect 403 "COAL TRAP  →  lease burned mid-flight, cached secret purged, pinned to the Audit Board"
request GET "/proxy/github/repos/$TROUPE_REPO/issues" -H "X-Lease-Token: $LEASE_TOKEN"
show 'import json,sys
d=json.load(sys.stdin); print("    response : %s" % d.get("error"))'
expect 401 "same token replayed  →  locked out (revocation is permanent for this lease)"

# ── Beat 4 ────────────────────────────────────────────────────────────────────
pause 4
header "BEAT 4 · One-file pack swap: north-pole.yaml → dunder-mifflin.yaml"
request POST /v1/pack/reload -H "X-Admin-Token: $ADMIN" -H 'content-type: application/json' -d '{"pack":"dunder-mifflin.yaml"}'
expect 200 "pack reloaded (any active leases revoked on swap)"
request GET /v1/pack
show 'import json,sys
d=json.load(sys.stdin)
print("    pack : %s  (%s)" % (d["pack_id"], d["file"]))
print("    cast : " + ", ".join("%s [%s]" % (m["character"], m["agent_id"]) for m in d["cast"]))
print("    traps: " + ", ".join(d["canary_routes"]))'
ok "same engine, new cast, zero code changes."

# ── Reset ─────────────────────────────────────────────────────────────────────
RESET_CMD=$(printf 'curl -sX POST %s/v1/pack/reload -H %s -H %s -d %s' "$BASE_URL" "'X-Admin-Token: <admin token>'" "'content-type: application/json'" "'{\"pack\":\"north-pole.yaml\"}'")
echo
if [[ "$RESET" == 1 ]]; then
  DO_RESET=1
elif [[ "$AUTO" == 0 ]]; then
  printf '%s▶ Press Enter to reset to north-pole.yaml for the next take (Ctrl-C to skip)...%s ' "$CYN" "$RST"
  if read -r _; then DO_RESET=1; else DO_RESET=0; echo; fi
else
  DO_RESET=0
fi
if [[ "${DO_RESET:-0}" == 1 ]]; then
  request POST /v1/pack/reload -H "X-Admin-Token: $ADMIN" -H 'content-type: application/json' -d '{"pack":"north-pole.yaml"}'
  expect 200 "reset to north-pole.yaml"
else
  note "To reset for take 2:  $RESET_CMD"
fi
echo
echo "${B}Done.${RST} Audit trail: $BASE_URL/v1/audit"

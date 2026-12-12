"""SQLite (WAL) store: leases, append-only audit_events, break_glass_requests."""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from packs.schema import LeasePolicy

from .models import AuditEvent, BreakGlassRequest, Lease

SCHEMA = """
CREATE TABLE IF NOT EXISTS leases (
  lease_id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  pack_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  purpose TEXT NOT NULL,
  policy_json TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active','revoked','expired')),
  created_at REAL NOT NULL,
  expires_at REAL NOT NULL,
  max_calls INTEGER NOT NULL,
  calls_used INTEGER NOT NULL DEFAULT 0,
  break_glass INTEGER NOT NULL DEFAULT 0,
  revoked_at REAL,
  revoked_reason TEXT
);
CREATE INDEX IF NOT EXISTS leases_status ON leases(status, expires_at);
CREATE TABLE IF NOT EXISTS audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,
  kind TEXT NOT NULL,
  decision TEXT NOT NULL,
  lease_id TEXT, agent_id TEXT, method TEXT, service TEXT, path TEXT,
  status_code INTEGER, reason TEXT,
  detail_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END;
CREATE TABLE IF NOT EXISTS break_glass_requests (
  request_id TEXT PRIMARY KEY,
  created_at REAL NOT NULL,
  agent_id TEXT NOT NULL,
  reason TEXT NOT NULL,
  method TEXT NOT NULL, service TEXT NOT NULL, path TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending','approved','denied','claimed')),
  claim_hash TEXT NOT NULL,
  pending_token TEXT,
  decided_at REAL,
  lease_id TEXT
);
"""


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class Store:
    """Thread-safe SQLite access. Every mutating op is a single transaction."""

    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None, timeout=10)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.executescript(SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def journal_mode(self) -> str:
        with self._lock:
            return str(self._db.execute("PRAGMA journal_mode").fetchone()[0])

    # ── leases ────────────────────────────────────────────────────────────
    def create_lease(self, *, pack_id: str, agent_id: str, policy: LeasePolicy, ttl_s: int,
                     purpose: str, break_glass: bool = False, now: float | None = None) -> tuple[Lease, str]:
        now = time.time() if now is None else now
        lease_id = "lse_" + secrets.token_hex(8)
        token = "tsl_" + secrets.token_urlsafe(32)
        with self._lock:
            self._db.execute(
                "INSERT INTO leases (lease_id, token_hash, pack_id, agent_id, purpose, policy_json, status,"
                " created_at, expires_at, max_calls, break_glass) VALUES (?,?,?,?,?,?,'active',?,?,?,?)",
                (lease_id, hash_token(token), pack_id, agent_id, purpose, policy.model_dump_json(),
                 now, now + ttl_s, policy.max_calls, int(break_glass)),
            )
        lease = self.get_lease(lease_id)
        assert lease is not None
        return lease, token

    @staticmethod
    def _lease(row: sqlite3.Row | None) -> Lease | None:
        if row is None:
            return None
        return Lease(
            lease_id=row["lease_id"], pack_id=row["pack_id"], agent_id=row["agent_id"],
            purpose=row["purpose"], status=row["status"], created_at=row["created_at"],
            expires_at=row["expires_at"], max_calls=row["max_calls"], calls_used=row["calls_used"],
            policy=LeasePolicy.model_validate_json(row["policy_json"]), break_glass=bool(row["break_glass"]),
            revoked_at=row["revoked_at"], revoked_reason=row["revoked_reason"],
        )

    def get_lease(self, lease_id: str) -> Lease | None:
        with self._lock:
            return self._lease(self._db.execute("SELECT * FROM leases WHERE lease_id=?", (lease_id,)).fetchone())

    def lease_by_token(self, token: str) -> Lease | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM leases WHERE token_hash=?", (hash_token(token),)).fetchone()
            return self._lease(row)

    def list_leases(self, *, status: str | None = None, limit: int = 200) -> list[Lease]:
        q, args = "SELECT * FROM leases", []
        if status:
            q += " WHERE status=?"
            args.append(status)
        q += " ORDER BY created_at DESC LIMIT ?"
        args.append(limit)
        with self._lock:
            return [lease for r in self._db.execute(q, args).fetchall() if (lease := self._lease(r))]

    def consume_call(self, lease_id: str, now: float | None = None) -> bool:
        """Atomically spend one call. False if the lease is not active, expired, or out of budget."""
        now = time.time() if now is None else now
        with self._lock:
            cur = self._db.execute(
                "UPDATE leases SET calls_used = calls_used + 1 WHERE lease_id=? AND status='active'"
                " AND expires_at > ? AND calls_used < max_calls", (lease_id, now))
            return cur.rowcount == 1

    def revoke(self, lease_id: str, reason: str, *, audit: AuditEvent | None = None,
               now: float | None = None) -> bool:
        """Revoke an active lease (and optionally append its audit event) in one transaction."""
        now = time.time() if now is None else now
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                cur = self._db.execute(
                    "UPDATE leases SET status='revoked', revoked_at=?, revoked_reason=?"
                    " WHERE lease_id=? AND status='active'", (now, reason, lease_id))
                changed = cur.rowcount == 1
                if audit is not None:
                    self._insert_audit(audit)
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
        return changed

    def expire_due(self, now: float | None = None) -> list[str]:
        now = time.time() if now is None else now
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                ids = [r[0] for r in self._db.execute(
                    "SELECT lease_id FROM leases WHERE status='active' AND expires_at <= ?", (now,))]
                if ids:
                    self._db.executemany("UPDATE leases SET status='expired' WHERE lease_id=? AND status='active'",
                                         [(i,) for i in ids])
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
        return ids

    # ── audit (append-only) ───────────────────────────────────────────────
    def _insert_audit(self, e: AuditEvent) -> int:
        cur = self._db.execute(
            "INSERT INTO audit_events (ts, kind, decision, lease_id, agent_id, method, service, path,"
            " status_code, reason, detail_json) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (e.ts, e.kind, e.decision, e.lease_id, e.agent_id, e.method, e.service, e.path,
             e.status_code, e.reason, json.dumps(e.detail, default=str)))
        return int(cur.lastrowid or 0)

    def append_audit(self, e: AuditEvent) -> AuditEvent:
        with self._lock:
            eid = self._insert_audit(e)
        return e.model_copy(update={"id": eid})

    def list_audit(self, *, limit: int = 200, kind: str | None = None, lease_id: str | None = None) -> list[AuditEvent]:
        q, args = "SELECT * FROM audit_events WHERE 1=1", []
        if kind:
            q += " AND kind=?"
            args.append(kind)
        if lease_id:
            q += " AND lease_id=?"
            args.append(lease_id)
        q += " ORDER BY id DESC LIMIT ?"
        args.append(limit)
        with self._lock:
            rows = self._db.execute(q, args).fetchall()
        return [AuditEvent(id=r["id"], ts=r["ts"], kind=r["kind"], decision=r["decision"], lease_id=r["lease_id"],
                           agent_id=r["agent_id"], method=r["method"], service=r["service"], path=r["path"],
                           status_code=r["status_code"], reason=r["reason"], detail=json.loads(r["detail_json"]))
                for r in rows]

    def raw_dump(self) -> str:
        """Every stored text value, for leak tests."""
        out: list[str] = []
        with self._lock:
            for table in ("leases", "audit_events", "break_glass_requests"):
                for row in self._db.execute(f"SELECT * FROM {table}"):  # noqa: S608 - fixed names
                    out.extend(str(v) for v in tuple(row))
        return "\n".join(out)

    # ── break glass ───────────────────────────────────────────────────────
    def create_break_glass(self, *, agent_id: str, reason: str, method: str, service: str,
                           path: str) -> tuple[BreakGlassRequest, str]:
        rid = "bg_" + secrets.token_hex(6)
        claim = "tsc_" + secrets.token_urlsafe(24)
        now = time.time()
        with self._lock:
            self._db.execute(
                "INSERT INTO break_glass_requests (request_id, created_at, agent_id, reason, method, service,"
                " path, status, claim_hash) VALUES (?,?,?,?,?,?,?,'pending',?)",
                (rid, now, agent_id, reason, method, service, path, hash_token(claim)))
        req = self.get_break_glass(rid)
        assert req is not None
        return req, claim

    def get_break_glass(self, rid: str) -> BreakGlassRequest | None:
        with self._lock:
            r = self._db.execute("SELECT * FROM break_glass_requests WHERE request_id=?", (rid,)).fetchone()
        if r is None:
            return None
        return BreakGlassRequest(request_id=r["request_id"], created_at=r["created_at"], agent_id=r["agent_id"],
                                 reason=r["reason"], method=r["method"], service=r["service"], path=r["path"],
                                 status=r["status"], decided_at=r["decided_at"], lease_id=r["lease_id"])

    def list_break_glass(self, limit: int = 50) -> list[BreakGlassRequest]:
        with self._lock:
            ids = [r[0] for r in self._db.execute(
                "SELECT request_id FROM break_glass_requests ORDER BY created_at DESC LIMIT ?", (limit,))]
        return [req for i in ids if (req := self.get_break_glass(i))]

    def approve_break_glass(self, rid: str, lease_id: str, token: str) -> bool:
        """Park the one-shot lease token until the requester claims it (hashed claim code)."""
        with self._lock:
            cur = self._db.execute(
                "UPDATE break_glass_requests SET status='approved', decided_at=?, lease_id=?, pending_token=?"
                " WHERE request_id=? AND status='pending'", (time.time(), lease_id, token, rid))
            return cur.rowcount == 1

    def deny_break_glass(self, rid: str) -> bool:
        with self._lock:
            cur = self._db.execute(
                "UPDATE break_glass_requests SET status='denied', decided_at=? WHERE request_id=? AND status='pending'",
                (time.time(), rid))
            return cur.rowcount == 1

    def claim_break_glass(self, rid: str, claim: str) -> str | None:
        """Hand the lease token over exactly once, then wipe it from the table."""
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                r = self._db.execute(
                    "SELECT pending_token FROM break_glass_requests WHERE request_id=? AND status='approved'"
                    " AND claim_hash=?", (rid, hash_token(claim))).fetchone()
                token = r[0] if r else None
                if token:
                    self._db.execute("UPDATE break_glass_requests SET status='claimed', pending_token=NULL"
                                     " WHERE request_id=?", (rid,))
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
        return token

    def ping(self) -> Any:
        with self._lock:
            return self._db.execute("SELECT 1").fetchone()[0]

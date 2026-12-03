"""SQLite database lifecycle, schema, and audit-chain integrity."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
from pathlib import Path

from ..constants import ZERO_HASH
from ..errors import ApplicationError, AuditServiceError
from ..events import event_hash


class SQLiteAuditDatabase:
    """Own secure file setup, connections, schema, and chain verification."""

    def __init__(self, database: str | Path, *, busy_timeout_ms: int) -> None:
        if (
            isinstance(busy_timeout_ms, bool)
            or not isinstance(busy_timeout_ms, int)
            or busy_timeout_ms < 0
        ):
            raise ValueError("busy_timeout_ms must be a non-negative integer")
        raw = str(database)
        if not raw or raw == ":memory:" or not Path(raw).is_absolute():
            raise ValueError("an absolute SQLite database file path is required")
        self._database = raw
        self._busy_timeout_ms = busy_timeout_ms
        Path(raw).parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(raw, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            info = os.lstat(raw)
            if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o077:
                raise ValueError(
                    "SQLite database must be a regular file with owner-only permissions"
                )
        else:
            os.close(fd)
        self._initialize()

    def connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(
            self._database, timeout=self._busy_timeout_ms / 1000,
            isolation_level=None,
        )
        db.row_factory = sqlite3.Row
        db.execute(f"PRAGMA busy_timeout={self._busy_timeout_ms}")
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def _initialize(self) -> None:
        db = self.connect()
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS remote_audit_events (
                    repository_id INTEGER NOT NULL,
                    sequence INTEGER NOT NULL,
                    event_id TEXT NOT NULL,
                    event_json TEXT NOT NULL,
                    event_hash TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    request_hash TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    plan_token TEXT,
                    PRIMARY KEY(repository_id, sequence),
                    UNIQUE(repository_id, event_id),
                    UNIQUE(repository_id, idempotency_key)
                );
                CREATE TABLE IF NOT EXISTS remote_audit_heads (
                    repository_id INTEGER PRIMARY KEY,
                    sequence INTEGER NOT NULL,
                    event_hash TEXT NOT NULL,
                    FOREIGN KEY(repository_id, sequence)
                        REFERENCES remote_audit_events(repository_id, sequence)
                );
                CREATE TABLE IF NOT EXISTS remote_audit_plans (
                    repository_id INTEGER NOT NULL,
                    plan_token TEXT NOT NULL,
                    creator_actor_id INTEGER NOT NULL,
                    event_sequence INTEGER NOT NULL,
                    PRIMARY KEY(repository_id, plan_token),
                    FOREIGN KEY(repository_id, event_sequence)
                        REFERENCES remote_audit_events(repository_id, sequence)
                );
                CREATE TABLE IF NOT EXISTS remote_audit_decisions (
                    repository_id INTEGER NOT NULL,
                    plan_token TEXT NOT NULL,
                    event_sequence INTEGER NOT NULL,
                    PRIMARY KEY(repository_id, plan_token),
                    FOREIGN KEY(repository_id, plan_token)
                        REFERENCES remote_audit_plans(repository_id, plan_token),
                    FOREIGN KEY(repository_id, event_sequence)
                        REFERENCES remote_audit_events(repository_id, sequence)
                );
                CREATE TABLE IF NOT EXISTS remote_audit_consumed_evidence (
                    repository_id INTEGER NOT NULL,
                    issuer TEXT NOT NULL,
                    evidence_id TEXT NOT NULL,
                    evidence_digest TEXT NOT NULL,
                    plan_token TEXT NOT NULL,
                    event_sequence INTEGER NOT NULL,
                    PRIMARY KEY(repository_id, issuer, evidence_id),
                    FOREIGN KEY(repository_id, event_sequence)
                        REFERENCES remote_audit_events(repository_id, sequence)
                );
                CREATE INDEX IF NOT EXISTS idx_remote_audit_plan_token
                    ON remote_audit_events(repository_id, plan_token, sequence);
            """)
            db.execute(
                "INSERT OR IGNORE INTO remote_audit_heads(repository_id, sequence, event_hash) "
                "SELECT e.repository_id, e.sequence, e.event_hash FROM remote_audit_events e "
                "JOIN (SELECT repository_id, MAX(sequence) AS sequence FROM remote_audit_events GROUP BY repository_id) latest "
                "ON latest.repository_id=e.repository_id AND latest.sequence=e.sequence"
            )
        finally:
            db.close()

    @staticmethod
    def decode_event(row: sqlite3.Row) -> dict[str, object]:
        value = json.loads(row["event_json"])
        if not isinstance(value, dict):
            raise AuditServiceError(422, "integrity_violation", "stored event is malformed")
        return value

    def verify_connection(self, db: sqlite3.Connection, repository_id: int) -> bool:
        rows = db.execute(
            "SELECT sequence, event_json, event_hash FROM remote_audit_events "
            "WHERE repository_id=? ORDER BY sequence",
            (repository_id,),
        ).fetchall()
        previous = ZERO_HASH
        try:
            for expected, row in enumerate(rows, start=1):
                event = self.decode_event(row)
                if (
                    row["sequence"] != expected
                    or event.get("sequence") != expected
                    or event.get("previous_hash") != previous
                    or event.get("event_hash") != row["event_hash"]
                    or row["event_hash"] != event_hash(event)
                ):
                    return False
                previous = str(row["event_hash"])
        except (ValueError, TypeError, RecursionError, ApplicationError, AuditServiceError):
            return False
        head = db.execute(
            "SELECT sequence, event_hash FROM remote_audit_heads WHERE repository_id=?",
            (repository_id,),
        ).fetchone()
        if not rows:
            return head is None
        return bool(
            head is not None
            and head["sequence"] == len(rows)
            and head["event_hash"] == previous
        )

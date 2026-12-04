"""SQLite read and verification operations for audit events."""

from __future__ import annotations

import sqlite3

from ..errors import AuditServiceError
from .sqlite_database import SQLiteAuditDatabase


class SQLiteAuditReader:
    """Read idempotency records and verified audit event pages."""

    def __init__(self, database: SQLiteAuditDatabase) -> None:
        self._database = database

    def lookup(self, repository_id: int, idempotency_key: str) -> dict[str, object] | None:
        db = self._database.connect()
        try:
            if not self._database.verify_connection(db, repository_id):
                raise AuditServiceError(422, "integrity_violation", "audit chain verification failed")
            row = db.execute(
                "SELECT event_json FROM remote_audit_events WHERE repository_id=? AND idempotency_key=?",
                (repository_id, idempotency_key),
            ).fetchone()
            return self._database.decode_event(row) if row else None
        except sqlite3.DatabaseError as exc:
            raise AuditServiceError(503, "repository_unavailable", "audit repository read failed", retryable=True) from exc
        finally:
            db.close()

    def list_events(self, repository_id: int, offset: int, limit: int) -> list[dict[str, object]]:
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be a non-negative integer")
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError("limit must be a positive integer")
        db = self._database.connect()
        try:
            if not self._database.verify_connection(db, repository_id):
                raise AuditServiceError(422, "integrity_violation", "audit chain verification failed")
            rows = db.execute(
                "SELECT event_json FROM remote_audit_events WHERE repository_id=? "
                "ORDER BY sequence LIMIT ? OFFSET ?",
                (repository_id, limit, offset),
            ).fetchall()
            return [self._database.decode_event(row) for row in rows]
        except sqlite3.DatabaseError as exc:
            raise AuditServiceError(503, "repository_unavailable", "audit repository read failed", retryable=True) from exc
        finally:
            db.close()

    def verify(self, repository_id: int) -> bool:
        db = self._database.connect()
        try:
            return self._database.verify_connection(db, repository_id)
        except sqlite3.DatabaseError as exc:
            raise AuditServiceError(503, "repository_unavailable", "audit repository verification failed", retryable=True) from exc
        finally:
            db.close()

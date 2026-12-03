"""Read-only PostgreSQL audit repository operations."""

from __future__ import annotations

from .remote_audit_service import AuditServiceError
from .postgres_audit_database import PostgresAuditDatabase
from .postgres_audit_integrity import PostgresAuditIntegrity


class PostgresAuditReader:
    def __init__(self, database: PostgresAuditDatabase, integrity: PostgresAuditIntegrity) -> None:
        self._database = database
        self._integrity = integrity

    def _read(self, repository_id: int, query: str, params: tuple) -> list[dict[str, object]]:
        conn = None
        try:
            conn = self._database.connect()
            with conn.cursor() as cursor:
                cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                self._database.configure(cursor)
                if not self._integrity.verify_cursor(cursor, repository_id):
                    raise AuditServiceError(422, "integrity_violation", "audit chain verification failed")
                cursor.execute(query, params)
                rows = cursor.fetchall()
                return [self._database.decode_event_document(row["event_document"]) for row in rows]
        except AuditServiceError:
            raise
        except Exception as exc:
            raise self._database.translate_database_error(exc) from exc
        finally:
            if conn is not None:
                self._database.close_quietly(conn)

    def lookup(self, repository_id: int, idempotency_key: str) -> dict[str, object] | None:
        rows = self._read(
            repository_id,
            "SELECT event_document FROM remote_audit.events "
            "WHERE repository_id = %s AND idempotency_key = %s",
            (repository_id, idempotency_key),
        )
        return rows[0] if rows else None

    def list_events(self, repository_id: int, offset: int, limit: int) -> list[dict[str, object]]:
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be a non-negative integer")
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError("limit must be a positive integer")
        return self._read(
            repository_id,
            "SELECT event_document FROM remote_audit.events "
            "WHERE repository_id = %s ORDER BY sequence LIMIT %s OFFSET %s",
            (repository_id, limit, offset),
        )

    def verify(self, repository_id: int) -> bool:
        conn = None
        try:
            conn = self._database.connect()
            with conn.cursor() as cursor:
                cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                self._database.configure(cursor)
                return self._integrity.verify_cursor(cursor, repository_id)
        except Exception as exc:
            raise self._database.translate_database_error(exc) from exc
        finally:
            if conn is not None:
                self._database.close_quietly(conn)

    def readiness(self, repository_id: int) -> bool:
        """Bounded readiness probe; checks the persisted head against the latest event."""
        conn = None
        try:
            conn = self._database.connect()
            with conn.cursor() as cursor:
                cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                self._database.configure(cursor)
                cursor.execute(
                    "SELECT h.sequence AS head_sequence, h.event_hash AS head_hash, "
                    "e.sequence AS event_sequence, e.event_hash AS event_hash "
                    "FROM (SELECT %s::bigint AS repository_id) target "
                    "LEFT JOIN remote_audit.heads h ON h.repository_id = target.repository_id "
                    "LEFT JOIN LATERAL ("
                    "  SELECT sequence, event_hash FROM remote_audit.events "
                    "  WHERE repository_id = target.repository_id "
                    "  ORDER BY sequence DESC LIMIT 1"
                    ") e ON TRUE",
                    (repository_id,),
                )
                row = cursor.fetchone()
                if row is None:
                    return False
                head_sequence, event_sequence = row["head_sequence"], row["event_sequence"]
                if head_sequence is None and event_sequence is None:
                    return True
                return (
                    head_sequence is not None
                    and event_sequence is not None
                    and head_sequence == event_sequence
                    and row["head_hash"] == row["event_hash"]
                )
        except Exception as exc:
            raise self._database.translate_database_error(exc) from exc
        finally:
            if conn is not None:
                self._database.close_quietly(conn)

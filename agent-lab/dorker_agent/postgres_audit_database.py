"""Connection and error handling for the PostgreSQL audit adapter."""

from __future__ import annotations

import json
from typing import Callable

from .remote_audit_service import AuditServiceError


class PostgresAuditDatabase:
    def __init__(self, connection_factory: Callable[[], object], statement_timeout_ms: int) -> None:
        self.connect = connection_factory
        self._statement_timeout_ms = statement_timeout_ms

    def configure(self, cursor) -> None:
        cursor.execute(
            "SELECT set_config('statement_timeout', %s, true), "
            "set_config('lock_timeout', %s, true), "
            "set_config('idle_in_transaction_session_timeout', %s, true)",
            (str(self._statement_timeout_ms), "1000", "5000"),
        )

    @staticmethod
    def decode_event_document(value: object) -> dict[str, object]:
        if isinstance(value, str):
            value = json.loads(value)
        if not isinstance(value, dict):
            raise AuditServiceError(422, "integrity_violation", "stored event is malformed")
        return value

    @staticmethod
    def rollback_quietly(conn) -> None:
        try:
            conn.rollback()
        except Exception:
            # Preserve the original transaction/connection failure.
            pass

    @staticmethod
    def close_quietly(conn) -> None:
        try:
            conn.close()
        except Exception:
            # Closing after commit must not turn a committed write into an apparent failure.
            pass

    @staticmethod
    def translate_database_error(exc: Exception, *, write: bool = False) -> AuditServiceError:
        sqlstate = getattr(exc, "sqlstate", None) or getattr(exc, "pgcode", None)
        if isinstance(sqlstate, str) and sqlstate.startswith("23"):
            return AuditServiceError(
                409, "transaction_conflict",
                "audit uniqueness or referential constraint rejected the write",
            )
        return AuditServiceError(
            503, "repository_unavailable",
            "audit repository transaction failed" if write else "audit repository read failed",
            retryable=True,
        )

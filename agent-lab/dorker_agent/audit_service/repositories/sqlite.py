"""SQLite audit repository adapter composed from storage read/write ports."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from ..constants import MAX_EVENTS
from ..errors import AuditServiceError
from ..models import AuthorizationResult, VerifiedApprovalEvidence
from ...artifacts import VerifiedGitHubActor
from .sqlite_database import SQLiteAuditDatabase
from .sqlite_reader import SQLiteAuditReader
from .sqlite_writer import SQLiteAuditWriter


class SQLiteAuditRepository:
    """Durable single-host repository facade over SQLite storage operations."""

    mode = "sqlite-file-test-only"

    def __init__(
        self, database: str | Path, *, max_events: int = MAX_EVENTS,
        busy_timeout_ms: int = 5_000,
    ) -> None:
        if isinstance(max_events, bool) or not isinstance(max_events, int) or max_events < 1:
            raise ValueError("max_events must be a positive integer")
        self._database = str(database)
        self._max_events = max_events
        self._busy_timeout_ms = busy_timeout_ms
        self._storage = SQLiteAuditDatabase(
            database, busy_timeout_ms=busy_timeout_ms,
        )
        self._writer = SQLiteAuditWriter(self._storage, max_events)
        self._reader = SQLiteAuditReader(self._storage)

    def _connect(self) -> sqlite3.Connection:
        return self._storage.connect()

    def _verify_connection(self, db: sqlite3.Connection, repository_id: int) -> bool:
        return self._storage.verify_connection(db, repository_id)

    def append(
        self, *, repository_id: int, idempotency_key: str, request_hash: str,
        event_type: str, actor: VerifiedGitHubActor, details: dict[str, object],
        approval_token: str | None,
        approval_evidence: VerifiedApprovalEvidence | None = None,
        authorization: AuthorizationResult | None = None,
    ) -> tuple[dict[str, object], bool]:
        return self._writer.append(
            repository_id=repository_id,
            idempotency_key=idempotency_key,
            request_hash=request_hash,
            event_type=event_type,
            actor=actor,
            details=details,
            approval_token=approval_token,
            approval_evidence=approval_evidence,
            authorization=authorization,
        )

    def lookup(self, repository_id: int, idempotency_key: str) -> dict[str, object] | None:
        return self._reader.lookup(repository_id, idempotency_key)

    def list_events(self, repository_id: int, offset: int, limit: int) -> list[dict[str, object]]:
        return self._reader.list_events(repository_id, offset, limit)

    def verify(self, repository_id: int) -> bool:
        return self._reader.verify(repository_id)

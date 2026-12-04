"""Public PostgreSQL audit repository facade and adapter composition."""

from __future__ import annotations

from typing import Callable

from .artifacts import VerifiedGitHubActor
from .audit_service.models import AuthorizationResult, VerifiedApprovalEvidence
from .postgres_audit_database import PostgresAuditDatabase
from .postgres_audit_integrity import PostgresAuditIntegrity
from .postgres_audit_reader import PostgresAuditReader
from .postgres_audit_writer import PostgresAuditWriter

_MAX_EVENTS = 10_000


class PostgresAuditRepository:
    """Multi-runner PostgreSQL audit store; all writes are transaction-serialized."""

    mode = "postgresql"

    def __init__(
        self,
        connection_factory: Callable[[], object],
        *,
        max_events: int = _MAX_EVENTS,
        statement_timeout_ms: int = 3_000,
        max_database_bytes: int = 450_000_000,
    ) -> None:
        if not callable(connection_factory):
            raise TypeError("connection_factory must be callable")
        if isinstance(max_events, bool) or not isinstance(max_events, int) or max_events < 1:
            raise ValueError("max_events must be a positive integer")
        if isinstance(statement_timeout_ms, bool) or not isinstance(statement_timeout_ms, int) or statement_timeout_ms < 1:
            raise ValueError("statement_timeout_ms must be a positive integer")
        if isinstance(max_database_bytes, bool) or not isinstance(max_database_bytes, int) or max_database_bytes < 1:
            raise ValueError("max_database_bytes must be a positive integer")
        self._connect = connection_factory
        self._database = PostgresAuditDatabase(connection_factory, statement_timeout_ms)
        self._integrity = PostgresAuditIntegrity(self._database, max_events)
        self._writer = PostgresAuditWriter(
            self._database, self._integrity,
            max_events=max_events, max_database_bytes=max_database_bytes,
        )
        self._reader = PostgresAuditReader(self._database, self._integrity)
        self._max_events = max_events
        self._statement_timeout_ms = statement_timeout_ms
        self._max_database_bytes = max_database_bytes

    @classmethod
    def from_dsn(
        cls, dsn: str, *, max_events: int = _MAX_EVENTS,
        statement_timeout_ms: int = 3_000,
        max_database_bytes: int = 450_000_000,
    ) -> "PostgresAuditRepository":
        if not isinstance(dsn, str) or not dsn.strip():
            raise ValueError("a PostgreSQL DSN is required")

        def connect():
            try:
                import psycopg
                from psycopg.rows import dict_row
            except ImportError as exc:
                raise RuntimeError("install psycopg[binary]>=3.2 to use PostgreSQL") from exc
            return psycopg.connect(
                dsn,
                row_factory=dict_row,
                connect_timeout=2,
                application_name="dorker-remote-audit",
            )

        return cls(
            connect, max_events=max_events,
            statement_timeout_ms=statement_timeout_ms,
            max_database_bytes=max_database_bytes,
        )

    def append(
        self, *, repository_id: int, idempotency_key: str, request_hash: str,
        event_type: str, actor: VerifiedGitHubActor, details: dict[str, object],
        approval_token: str | None,
        approval_evidence: VerifiedApprovalEvidence | None = None,
        authorization: AuthorizationResult | None = None,
    ) -> tuple[dict[str, object], bool]:
        return self._writer.append(
            repository_id=repository_id, idempotency_key=idempotency_key,
            request_hash=request_hash, event_type=event_type, actor=actor,
            details=details, approval_token=approval_token,
            approval_evidence=approval_evidence, authorization=authorization,
        )

    def lookup(self, repository_id: int, idempotency_key: str) -> dict[str, object] | None:
        return self._reader.lookup(repository_id, idempotency_key)

    def list_events(self, repository_id: int, offset: int, limit: int) -> list[dict[str, object]]:
        return self._reader.list_events(repository_id, offset, limit)

    def verify(self, repository_id: int) -> bool:
        return self._reader.verify(repository_id)

    def readiness(self, repository_id: int) -> bool:
        """Bounded readiness probe; checks the persisted head against the latest event."""
        return self._reader.readiness(repository_id)

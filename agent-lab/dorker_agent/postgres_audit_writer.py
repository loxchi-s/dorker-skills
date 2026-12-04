"""Transactional PostgreSQL audit event writer."""

from __future__ import annotations

import copy
import json
import uuid
from datetime import datetime, timezone

from .artifacts import VerifiedGitHubActor
from .audit_service.constants import ZERO_HASH as _ZERO_HASH
from .audit_service.errors import AdapterError
from .audit_service.events import event_hash as _event_hash
from .audit_service.models import AuthorizationResult, VerifiedApprovalEvidence
from .postgres_audit_database import PostgresAuditDatabase
from .postgres_audit_integrity import PostgresAuditIntegrity
from .postgres_audit_write_validation import (
    validate_plan_transition,
    validate_repository_capacity,
)


class PostgresAuditWriter:
    def __init__(
        self, database: PostgresAuditDatabase, integrity: PostgresAuditIntegrity,
        *, max_events: int, max_database_bytes: int,
    ) -> None:
        self._database = database
        self._integrity = integrity
        self._max_events = max_events
        self._max_database_bytes = max_database_bytes

    def append(
        self, *, repository_id: int, idempotency_key: str, request_hash: str,
        event_type: str, actor: VerifiedGitHubActor, details: dict[str, object],
        approval_token: str | None,
        approval_evidence: VerifiedApprovalEvidence | None = None,
        authorization: AuthorizationResult | None = None,
    ) -> tuple[dict[str, object], bool]:
        conn = None
        try:
            conn = self._database.connect()
            with conn.cursor() as cursor:
                self._database.configure(cursor)
                # Hash the repository ID in PostgreSQL; the transaction lock also
                # protects the empty-chain case where no head row exists yet.
                cursor.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                    (str(repository_id),),
                )
                if not self._integrity.verify_cursor(cursor, repository_id):
                    raise AdapterError("integrity_violation", "audit chain verification failed")

                cursor.execute(
                    "SELECT request_hash, event_document FROM remote_audit.events "
                    "WHERE repository_id = %s AND idempotency_key = %s",
                    (repository_id, idempotency_key),
                )
                prior = cursor.fetchone()
                if prior is not None:
                    if str(prior["request_hash"]).strip() != request_hash:
                        raise AdapterError("idempotency_conflict", "idempotency key was reused")
                    event = self._database.decode_event_document(prior["event_document"])
                    conn.commit()
                    return event, True

                validate_repository_capacity(
                    cursor, repository_id, self._max_events, self._max_database_bytes,
                )
                token = str(approval_token)
                validate_plan_transition(
                    cursor, repository_id, token, event_type, actor,
                    approval_evidence, authorization,
                )
                cursor.execute(
                    "SELECT sequence, event_hash FROM remote_audit.heads WHERE repository_id = %s",
                    (repository_id,),
                )
                head = cursor.fetchone()
                sequence = int(head["sequence"]) + 1 if head else 1
                previous_hash = str(head["event_hash"]).strip() if head else _ZERO_HASH
                timestamp = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
                event_details = copy.deepcopy(details)
                if event_type != "gc_plan_created":
                    event_details = {
                        **event_details,
                        "approval_evidence": {
                            "issuer": approval_evidence.issuer,
                            "evidence_id": approval_evidence.evidence_id,
                            "evidence_digest": approval_evidence.evidence_digest,
                        },
                        "authorization": {
                            "decision_id": authorization.decision_id,
                            "policy_version": authorization.policy_version,
                        },
                    }
                event: dict[str, object] = {
                    "sequence": sequence,
                    "event_id": str(uuid.uuid4()),
                    "event_type": event_type,
                    "actor_id": actor.github_id,
                    "actor_login": actor.login,
                    "timestamp": timestamp,
                    "details": event_details,
                    "idempotency_key": idempotency_key,
                    "request_hash": request_hash,
                    "previous_hash": previous_hash,
                    "event_hash": "",
                }
                event["event_hash"] = _event_hash(event)
                cursor.execute(
                    "INSERT INTO remote_audit.events "
                    "(repository_id, sequence, event_id, event_document, event_hash, "
                    "idempotency_key, request_hash, event_type, plan_token) "
                    "VALUES (%s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s)",
                    (
                        repository_id, sequence, event["event_id"],
                        json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False),
                        event["event_hash"], idempotency_key, request_hash, event_type, token,
                    ),
                )
                cursor.execute(
                    "INSERT INTO remote_audit.heads (repository_id, sequence, event_hash) "
                    "VALUES (%s, %s, %s) ON CONFLICT (repository_id) DO UPDATE "
                    "SET sequence = EXCLUDED.sequence, event_hash = EXCLUDED.event_hash, updated_at = clock_timestamp()",
                    (repository_id, sequence, event["event_hash"]),
                )
                if event_type == "gc_plan_created":
                    cursor.execute(
                        "INSERT INTO remote_audit.plans (repository_id, plan_token, creator_actor_id, event_sequence) "
                        "VALUES (%s, %s, %s, %s)",
                        (repository_id, token, actor.github_id, sequence),
                    )
                else:
                    cursor.execute(
                        "INSERT INTO remote_audit.decisions (repository_id, plan_token, event_sequence) "
                        "VALUES (%s, %s, %s)",
                        (repository_id, token, sequence),
                    )
                    cursor.execute(
                        "INSERT INTO remote_audit.consumed_evidence "
                        "(repository_id, issuer, evidence_id, evidence_digest, plan_token, event_sequence) "
                        "VALUES (%s, %s, %s, %s, %s, %s)",
                        (
                            repository_id, approval_evidence.issuer, approval_evidence.evidence_id,
                            approval_evidence.evidence_digest, token, sequence,
                        ),
                    )
            # Explicit commit before reporting success. If commit outcome is
            # uncertain, callers must retry the exact idempotent request.
            conn.commit()
            return event, False
        except AdapterError:
            if conn is not None:
                self._database.rollback_quietly(conn)
            raise
        except Exception as exc:
            if conn is not None:
                self._database.rollback_quietly(conn)
            raise self._database.translate_database_error(exc, write=True) from exc
        finally:
            if conn is not None:
                self._database.close_quietly(conn)

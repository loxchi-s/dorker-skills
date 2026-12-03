"""Transactional SQLite writes for remote audit events."""

from __future__ import annotations

import json
import sqlite3

from ...artifacts import VerifiedGitHubActor
from ..constants import ZERO_HASH
from ..errors import AuditServiceError
from ..events import build_audit_event
from ..models import AuthorizationResult, VerifiedApprovalEvidence
from .sqlite_database import SQLiteAuditDatabase


class SQLiteAuditWriter:
    """Append an audit event and its side-table records atomically."""

    def __init__(self, database: SQLiteAuditDatabase, max_events: int) -> None:
        self._database = database
        self._max_events = max_events

    def append(
        self, *, repository_id: int, idempotency_key: str, request_hash: str,
        event_type: str, actor: VerifiedGitHubActor, details: dict[str, object],
        approval_token: str | None,
        approval_evidence: VerifiedApprovalEvidence | None = None,
        authorization: AuthorizationResult | None = None,
    ) -> tuple[dict[str, object], bool]:
        db = self._database.connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            if not self._database.verify_connection(db, repository_id):
                raise AuditServiceError(422, "integrity_violation", "audit chain verification failed")
            prior = db.execute(
                "SELECT request_hash, event_json FROM remote_audit_events "
                "WHERE repository_id=? AND idempotency_key=?",
                (repository_id, idempotency_key),
            ).fetchone()
            if prior is not None:
                if prior["request_hash"] != request_hash:
                    raise AuditServiceError(409, "idempotency_conflict", "idempotency key was reused")
                event = json.loads(prior["event_json"])
                db.commit()
                return event, True

            count = db.execute(
                "SELECT COUNT(*) FROM remote_audit_events WHERE repository_id=?",
                (repository_id,),
            ).fetchone()[0]
            if count >= self._max_events:
                raise AuditServiceError(
                    503, "unavailable", "audit repository capacity reached", retryable=True,
                )

            token = str(approval_token)
            if event_type == "gc_plan_created":
                existing = db.execute(
                    "SELECT 1 FROM remote_audit_plans WHERE repository_id=? AND plan_token=?",
                    (repository_id, token),
                ).fetchone()
                if existing:
                    raise AuditServiceError(409, "decision_conflict", "plan token already exists")
            else:
                plan = db.execute(
                    "SELECT creator_actor_id FROM remote_audit_plans WHERE repository_id=? AND plan_token=?",
                    (repository_id, token),
                ).fetchone()
                if plan is None:
                    raise AuditServiceError(404, "not_found", "GC plan was not found")
                if plan["creator_actor_id"] == actor.github_id:
                    raise AuditServiceError(403, "forbidden", "creator cannot approve own plan")
                decision = db.execute(
                    "SELECT 1 FROM remote_audit_decisions WHERE repository_id=? AND plan_token=?",
                    (repository_id, token),
                ).fetchone()
                if decision:
                    raise AuditServiceError(409, "decision_conflict", "plan already has a terminal decision")
                if approval_evidence is None or authorization is None or not authorization.allowed:
                    raise AuditServiceError(403, "approval_evidence_required", "verified approval evidence is required")
                consumed = db.execute(
                    "SELECT 1 FROM remote_audit_consumed_evidence WHERE repository_id=? AND issuer=? AND evidence_id=?",
                    (repository_id, approval_evidence.issuer, approval_evidence.evidence_id),
                ).fetchone()
                if consumed:
                    raise AuditServiceError(409, "approval_evidence_replayed", "approval evidence was already consumed")

            last = db.execute(
                "SELECT sequence, event_hash FROM remote_audit_events WHERE repository_id=? ORDER BY sequence DESC LIMIT 1",
                (repository_id,),
            ).fetchone()
            sequence = int(last["sequence"]) + 1 if last else 1
            previous_hash = str(last["event_hash"]) if last else ZERO_HASH
            event = build_audit_event(
                sequence=sequence, previous_hash=previous_hash,
                event_type=event_type, actor=actor, details=details,
                idempotency_key=idempotency_key, request_hash=request_hash,
                approval_evidence=approval_evidence, authorization=authorization,
            )
            event_json = json.dumps(
                event, sort_keys=True, separators=(",", ":"),
                ensure_ascii=True, allow_nan=False,
            )
            db.execute(
                "INSERT INTO remote_audit_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (repository_id, sequence, event["event_id"], event_json, event["event_hash"],
                 idempotency_key, request_hash, event_type, token),
            )
            db.execute(
                "INSERT INTO remote_audit_heads(repository_id, sequence, event_hash) VALUES (?, ?, ?) "
                "ON CONFLICT(repository_id) DO UPDATE SET sequence=excluded.sequence, event_hash=excluded.event_hash",
                (repository_id, sequence, event["event_hash"]),
            )
            if event_type == "gc_plan_created":
                db.execute(
                    "INSERT INTO remote_audit_plans VALUES (?, ?, ?, ?)",
                    (repository_id, token, actor.github_id, sequence),
                )
            else:
                db.execute(
                    "INSERT INTO remote_audit_decisions VALUES (?, ?, ?)",
                    (repository_id, token, sequence),
                )
                db.execute(
                    "INSERT INTO remote_audit_consumed_evidence VALUES (?, ?, ?, ?, ?, ?)",
                    (repository_id, approval_evidence.issuer, approval_evidence.evidence_id,
                     approval_evidence.evidence_digest, token, sequence),
                )
            db.commit()
            return event, False
        except sqlite3.IntegrityError as exc:
            db.rollback()
            raise AuditServiceError(409, "transaction_conflict", "audit uniqueness constraint rejected the write") from exc
        except sqlite3.DatabaseError as exc:
            db.rollback()
            raise AuditServiceError(503, "repository_unavailable", "audit repository transaction failed", retryable=True) from exc
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

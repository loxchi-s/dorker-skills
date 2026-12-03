"""Database-backed validation of PostgreSQL audit write constraints."""

from __future__ import annotations

from .artifacts import VerifiedGitHubActor
from .remote_audit_service import (
    AuditServiceError,
    AuthorizationResult,
    VerifiedApprovalEvidence,
)


def validate_repository_capacity(
    cursor, repository_id: int, max_events: int, max_database_bytes: int,
) -> None:
    cursor.execute("SELECT pg_database_size(current_database()) AS database_bytes")
    database_bytes = int(cursor.fetchone()["database_bytes"])
    if database_bytes >= self._max_database_bytes:
        raise AuditServiceError(
            503, "database_budget_reached",
            "database reached the configured 90% Free-plan operating ceiling",
            retryable=False,
        )

    cursor.execute(
        "SELECT COUNT(*) AS event_count FROM remote_audit.events WHERE repository_id = %s",
        (repository_id,),
    )
    if int(cursor.fetchone()["event_count"]) >= self._max_events:
        raise AuditServiceError(503, "unavailable", "audit repository capacity reached", retryable=True)




def validate_plan_transition(
    cursor, repository_id: int, token: str, event_type: str,
    actor: VerifiedGitHubActor,
    approval_evidence: VerifiedApprovalEvidence | None,
    authorization: AuthorizationResult | None,
) -> None:
    if event_type == "gc_plan_created":
        cursor.execute(
            "SELECT 1 FROM remote_audit.plans WHERE repository_id = %s AND plan_token = %s",
            (repository_id, token),
        )
        if cursor.fetchone() is not None:
            raise AuditServiceError(409, "decision_conflict", "plan token already exists")
    else:
        cursor.execute(
            "SELECT creator_actor_id FROM remote_audit.plans "
            "WHERE repository_id = %s AND plan_token = %s",
            (repository_id, token),
        )
        plan = cursor.fetchone()
        if plan is None:
            raise AuditServiceError(404, "not_found", "GC plan was not found")
        if int(plan["creator_actor_id"]) == actor.github_id:
            raise AuditServiceError(403, "forbidden", "creator cannot approve own plan")
        cursor.execute(
            "SELECT 1 FROM remote_audit.decisions WHERE repository_id = %s AND plan_token = %s",
            (repository_id, token),
        )
        if cursor.fetchone() is not None:
            raise AuditServiceError(409, "decision_conflict", "plan already has a terminal decision")
        if approval_evidence is None or authorization is None or not authorization.allowed:
            raise AuditServiceError(403, "approval_evidence_required", "verified approval evidence is required")
        cursor.execute(
            "SELECT 1 FROM remote_audit.consumed_evidence "
            "WHERE repository_id = %s AND issuer = %s AND evidence_id = %s",
            (repository_id, approval_evidence.issuer, approval_evidence.evidence_id),
        )
        if cursor.fetchone() is not None:
            raise AuditServiceError(409, "approval_evidence_replayed", "approval evidence was already consumed")



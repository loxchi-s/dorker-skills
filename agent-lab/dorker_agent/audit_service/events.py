"""Canonical audit-event construction and hash-chain primitives."""

from __future__ import annotations

import copy
import hashlib
import json
import uuid
from datetime import datetime, timezone

from ..artifacts import VerifiedGitHubActor
from .errors import AuditServiceError
from .models import AuthorizationResult, VerifiedApprovalEvidence


def canonical_hash(value: dict[str, object]) -> str:
    """Hash a value using the audit event's canonical JSON encoding."""
    try:
        encoded = json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise AuditServiceError(400, "invalid_request", "request is not canonical JSON") from exc
    return hashlib.sha256(encoded).hexdigest()


# Compatibility export retained for existing repository integrations.
_canonical_hash = canonical_hash


def _event_hash(event: dict[str, object]) -> str:
    payload = {key: value for key, value in event.items() if key != "event_hash"}
    return canonical_hash(payload)


def _build_audit_event(
    *, sequence: int, previous_hash: str, event_type: str,
    actor: VerifiedGitHubActor, details: dict[str, object],
    idempotency_key: str, request_hash: str,
    approval_evidence: VerifiedApprovalEvidence | None,
    authorization: AuthorizationResult | None,
) -> dict[str, object]:
    event_details = copy.deepcopy(details)
    if event_type != "gc_plan_created":
        if approval_evidence is None or authorization is None or not authorization.allowed:
            raise AuditServiceError(403, "approval_evidence_required", "verified approval evidence is required")
        event_details.update({
            "approval_evidence": {
                "issuer": approval_evidence.issuer,
                "evidence_id": approval_evidence.evidence_id,
                "evidence_digest": approval_evidence.evidence_digest,
            },
            "authorization": {
                "decision_id": authorization.decision_id,
                "policy_version": authorization.policy_version,
            },
        })
    event: dict[str, object] = {
        "sequence": sequence,
        "event_id": str(uuid.uuid4()),
        "event_type": event_type,
        "actor_id": actor.github_id,
        "actor_login": actor.login,
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "details": event_details,
        "idempotency_key": idempotency_key,
        "request_hash": request_hash,
        "previous_hash": previous_hash,
        "event_hash": "",
    }
    event["event_hash"] = _event_hash(event)
    return event

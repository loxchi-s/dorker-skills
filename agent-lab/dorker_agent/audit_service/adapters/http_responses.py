"""Stable JSON response mapping for the remote audit HTTP adapter."""

from __future__ import annotations

import json

from ..errors import AuditServiceError

HTTP_STATUS_BY_APPLICATION_CODE = {
    "invalid_request": 400,
    "unauthenticated": 401,
    "forbidden": 403,
    "invalid_approval_evidence": 403,
    "approval_evidence_required": 403,
    "not_found": 404,
    "idempotency_conflict": 409,
    "decision_conflict": 409,
    "transaction_conflict": 409,
    "approval_evidence_replayed": 409,
    "integrity_violation": 422,
    "approval_evidence_unavailable": 503,
    "authorization_unavailable": 503,
    "unavailable": 503,
    "repository_unavailable": 503,
    "database_budget_reached": 503,
}


def success(result, request_id: str) -> dict[str, object]:
    return {
        "request_id": request_id,
        "idempotency_key": result.idempotency_key,
        "event_id": result.event_id,
        "sequence": result.sequence,
        "event_hash": result.event_hash,
        "replayed": result.replayed,
    }


def json_response(
    status: int, value: dict[str, object],
) -> tuple[int, dict[str, str], bytes]:
    payload = json.dumps(
        value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False,
    ).encode("utf-8")
    if len(payload) > 256 * 1024:
        raise AuditServiceError(
            503, "unavailable", "response exceeds 256 KiB", retryable=True,
        )
    return status, {
        "Content-Type": "application/json", "Cache-Control": "no-store",
    }, payload


def error_response(
    status: int, code: str, message: str, request_id: str,
    retryable: bool = False,
) -> tuple[int, dict[str, str], bytes]:
    return json_response(status, {"error": {
        "code": code, "message": message, "retryable": retryable,
        "request_id": request_id,
    }})

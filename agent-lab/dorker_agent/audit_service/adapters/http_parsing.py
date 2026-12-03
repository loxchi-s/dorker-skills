"""Bounded parsing helpers for the remote audit HTTP adapter."""

from __future__ import annotations

import base64
import json

from ...artifacts import GitHubActorClaim
from ..constants import MAX_REQUEST_BODY_BYTES
from ..errors import AuditServiceError

MAX_BODY_BYTES = MAX_REQUEST_BODY_BYTES


def strict_object(raw: bytes) -> dict[str, object]:
    if len(raw) > MAX_BODY_BYTES:
        raise AuditServiceError(413, "invalid_request", "request body exceeds 64 KiB")

    def reject_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    try:
        value = json.loads(
            raw.decode("utf-8"), object_pairs_hook=reject_duplicates,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise AuditServiceError(
            400, "invalid_request", "request JSON is invalid",
        ) from exc
    if not isinstance(value, dict):
        raise AuditServiceError(
            400, "invalid_request", "request body must be an object",
        )
    return value


def claim_from_bearer(token: str) -> GitHubActorClaim:
    if not token or len(token) > 16_384:
        raise AuditServiceError(
            401, "unauthenticated", "bearer token is missing or oversized",
        )
    parts = token.split(".")
    if len(parts) != 3:
        raise AuditServiceError(401, "unauthenticated", "bearer token is malformed")
    try:
        raw = base64.b64decode(
            parts[1] + "=" * (-len(parts[1]) % 4),
            altchars=b"-_", validate=True,
        )
        payload = strict_object(raw)
    except (ValueError, AuditServiceError) as exc:
        raise AuditServiceError(
            401, "unauthenticated", "bearer token claims are malformed",
        ) from exc

    actor_id = payload.get("actor_id")
    actor_login = payload.get("actor")
    if isinstance(actor_id, bool) or not (
        isinstance(actor_id, int)
        or isinstance(actor_id, str) and actor_id.isdecimal()
    ):
        raise AuditServiceError(
            401, "unauthenticated", "bearer token actor ID is invalid",
        )
    try:
        numeric_id = int(actor_id)
    except (TypeError, ValueError) as exc:
        raise AuditServiceError(
            401, "unauthenticated", "bearer token actor ID is invalid",
        ) from exc
    if (
        numeric_id < 1 or not isinstance(actor_login, str)
        or not actor_login.strip() or len(actor_login) > 39
    ):
        raise AuditServiceError(
            401, "unauthenticated", "bearer token actor is invalid",
        )
    return GitHubActorClaim(numeric_id, actor_login, token)


def required_string(value: object) -> str:
    if not isinstance(value, str):
        raise AuditServiceError(400, "invalid_request", "request field must be a string")
    return value


def required_object(value: object, label: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise AuditServiceError(
            400, "invalid_request", f"{label} must be an object",
        )
    return value


def encode_cursor(offset: int) -> str:
    return base64.urlsafe_b64encode(
        str(offset).encode("ascii"),
    ).rstrip(b"=").decode("ascii")


def decode_cursor(cursor: str | None) -> int:
    if cursor is None:
        return 0
    if not isinstance(cursor, str) or not 1 <= len(cursor) <= 128:
        raise AuditServiceError(400, "invalid_request", "cursor is invalid")
    try:
        raw = base64.b64decode(
            cursor + "=" * (-len(cursor) % 4),
            altchars=b"-_", validate=True,
        )
        value = raw.decode("ascii")
        if not value.isdecimal() or len(value) > 10:
            raise ValueError("invalid cursor")
        return int(value)
    except (ValueError, UnicodeDecodeError) as exc:
        raise AuditServiceError(
            400, "invalid_request", "cursor is invalid",
        ) from exc

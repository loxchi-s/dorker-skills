"""HTTP request/response adapter for remote audit application use cases."""
from __future__ import annotations

import base64
import json
import uuid
from urllib.parse import parse_qs, unquote, urlsplit

from ...artifacts import GitHubActorClaim, VerifiedGitHubActor
from ..constants import MAX_REQUEST_BODY_BYTES
from ..contracts import (
    CheckAuditHealthQuery,
    CreatePlanCommand,
    ListAuditEventsQuery,
    LookupIdempotencyQuery,
    RecordDecisionCommand,
)
from ..errors import ApplicationError, AuditServiceError
from ..application import RemoteAuditApplicationService

_MAX_BODY_BYTES = MAX_REQUEST_BODY_BYTES
_HTTP_STATUS_BY_APPLICATION_CODE = {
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


def _strict_object(raw: bytes) -> dict[str, object]:
    if len(raw) > _MAX_BODY_BYTES:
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


def _claim_from_bearer(token: str) -> GitHubActorClaim:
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
        payload = _strict_object(raw)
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


class RemoteAuditHTTPAdapter:
    """Maps HTTP requests and application errors to HTTP responses."""

    def __init__(self, application: RemoteAuditApplicationService) -> None:
        self._application = application

    def handle(
        self, method: str, target: str, headers: dict[str, str] | None = None,
        body: bytes = b"",
    ) -> tuple[int, dict[str, str], bytes]:
        request_id = str(uuid.uuid4())
        try:
            if not isinstance(method, str) or method not in {"GET", "POST"}:
                raise AuditServiceError(400, "invalid_request", "HTTP method is invalid")
            if not isinstance(target, str) or not target or len(target) > 4096:
                raise AuditServiceError(
                    400, "invalid_request", "request target is invalid or oversized",
                )
            if not isinstance(body, bytes):
                raise AuditServiceError(400, "invalid_request", "request body must be bytes")
            if headers is not None and not isinstance(headers, dict):
                raise AuditServiceError(400, "invalid_request", "request headers are invalid")
            if headers is not None and any(
                not isinstance(key, str) or not isinstance(value, str)
                for key, value in headers.items()
            ):
                raise AuditServiceError(400, "invalid_request", "request headers are invalid")
            normalized_headers = {
                key.lower(): value for key, value in (headers or {}).items()
            }
            if len(body) > _MAX_BODY_BYTES:
                raise AuditServiceError(
                    413, "invalid_request", "request body exceeds 64 KiB",
                )
            parsed = urlsplit(target)
            if parsed.fragment:
                raise AuditServiceError(
                    400, "invalid_request", "URL fragment is not allowed",
                )
            path = parsed.path

            if method == "GET" and path == "/v1/audit/health":
                actor = self._authenticate(normalized_headers)
                result = self._application.check_health(CheckAuditHealthQuery(actor))
                return self._json(200, {
                    "ready": result.ready, "mode": result.mode,
                    "request_id": request_id,
                })

            actor = self._authenticate(normalized_headers)
            if method == "POST" and path == "/v1/audit/plans":
                payload = _strict_object(body)
                if set(payload) != {"idempotency_key", "plan"}:
                    raise AuditServiceError(
                        400, "invalid_request", "plan request fields are invalid",
                    )
                result = self._application.create_plan(CreatePlanCommand(
                    actor=actor,
                    idempotency_key=self._required_string(payload["idempotency_key"]),
                    plan=self._required_object(payload["plan"], "plan"),
                ))
                return self._json(200, self._success(result, request_id))

            if method == "POST" and path == "/v1/audit/decisions":
                payload = _strict_object(body)
                if set(payload) != {
                    "idempotency_key", "approval_token", "decision", "evidence",
                }:
                    raise AuditServiceError(
                        400, "invalid_request", "decision request fields are invalid",
                    )
                result = self._application.record_decision(RecordDecisionCommand(
                    actor=actor,
                    idempotency_key=self._required_string(payload["idempotency_key"]),
                    approval_token=self._required_string(payload["approval_token"]),
                    decision=self._required_string(payload["decision"]),
                    evidence_envelope=self._required_object(
                        payload["evidence"], "evidence envelope",
                    ),
                ))
                return self._json(200, self._success(result, request_id))

            if method == "GET" and path.startswith("/v1/audit/idempotency/"):
                key = unquote(path.rsplit("/", 1)[-1])
                result = self._application.lookup_idempotency(
                    LookupIdempotencyQuery(actor, key),
                )
                return self._json(200, self._success(result, request_id))

            if method == "GET" and path == "/v1/audit/events":
                if len(parsed.query) > 2048:
                    raise AuditServiceError(
                        400, "invalid_request", "event query is oversized",
                    )
                query = parse_qs(
                    parsed.query, strict_parsing=True, max_num_fields=2,
                )
                if set(query) - {"limit", "cursor"} or any(
                    len(values) != 1 for values in query.values()
                ):
                    raise AuditServiceError(
                        400, "invalid_request", "event query parameters are invalid",
                    )
                raw_limit = query.get("limit", ["100"])[0]
                if not raw_limit.isdecimal() or not 1 <= int(raw_limit) <= 1000:
                    raise AuditServiceError(
                        400, "invalid_request", "limit must be 1..1000",
                    )
                offset = self._decode_cursor(query.get("cursor", [None])[0])
                page = self._application.list_events(ListAuditEventsQuery(
                    actor=actor, offset=offset, limit=int(raw_limit),
                ))
                next_cursor = (
                    self._encode_cursor(page.next_offset)
                    if page.next_offset is not None else None
                )
                return self._json(200, {
                    "events": list(page.events), "next_cursor": next_cursor,
                })

            raise AuditServiceError(404, "not_found", "endpoint was not found")
        except ApplicationError as exc:
            status = _HTTP_STATUS_BY_APPLICATION_CODE.get(exc.code, 500)
            return self.error(status, exc.code, str(exc), request_id, exc.retryable)
        except AuditServiceError as exc:
            return self.error(
                exc.status, exc.code, str(exc), request_id, exc.retryable,
            )
        except (ValueError, TypeError, RecursionError):
            return self.error(
                400, "invalid_request", "request fields are invalid", request_id,
            )

    def _authenticate(self, headers: dict[str, str]) -> VerifiedGitHubActor:
        authorization = headers.get("authorization", "")
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token or " " in token:
            raise AuditServiceError(
                401, "unauthenticated", "bearer token is required",
            )
        return self._application.authenticate_claim(_claim_from_bearer(token))

    @staticmethod
    def _required_string(value: object) -> str:
        if not isinstance(value, str):
            raise AuditServiceError(400, "invalid_request", "request field must be a string")
        return value

    @staticmethod
    def _required_object(value: object, label: str) -> dict[str, object]:
        if not isinstance(value, dict):
            raise AuditServiceError(
                400, "invalid_request", f"{label} must be an object",
            )
        return value

    @staticmethod
    def _encode_cursor(offset: int) -> str:
        return base64.urlsafe_b64encode(
            str(offset).encode("ascii"),
        ).rstrip(b"=").decode("ascii")

    @staticmethod
    def _decode_cursor(cursor: str | None) -> int:
        if cursor is None:
            return 0
        if not isinstance(cursor, str) or not 1 <= len(cursor) <= 128:
            raise AuditServiceError(400, "invalid_request", "cursor is invalid")
        try:
            raw = base64.urlsafe_b64decode(
                cursor + "=" * (-len(cursor) % 4),
            )
            value = raw.decode("ascii")
            if not value.isdecimal() or len(value) > 10:
                raise ValueError("invalid cursor")
            return int(value)
        except (ValueError, UnicodeDecodeError) as exc:
            raise AuditServiceError(
                400, "invalid_request", "cursor is invalid",
            ) from exc

    @staticmethod
    def _success(result, request_id: str) -> dict[str, object]:
        return {
            "request_id": request_id,
            "idempotency_key": result.idempotency_key,
            "event_id": result.event_id,
            "sequence": result.sequence,
            "event_hash": result.event_hash,
            "replayed": result.replayed,
        }

    @staticmethod
    def _json(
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

    @classmethod
    def error(
        cls, status: int, code: str, message: str, request_id: str,
        retryable: bool = False,
    ) -> tuple[int, dict[str, str], bytes]:
        return cls._json(status, {"error": {
            "code": code, "message": message, "retryable": retryable,
            "request_id": request_id,
        }})

"""HTTP route dispatch for remote audit application use cases."""

from __future__ import annotations

from urllib.parse import parse_qs, unquote

from ...artifacts import VerifiedGitHubActor
from ..application import RemoteAuditApplicationService
from ..contracts import (
    CheckAuditHealthQuery,
    CreatePlanCommand,
    ListAuditEventsQuery,
    LookupIdempotencyQuery,
    RecordDecisionCommand,
)
from ..errors import AuditServiceError
from .http_parsing import (
    claim_from_bearer,
    decode_cursor,
    encode_cursor,
    required_object,
    required_string,
    strict_object,
)
from .http_responses import json_response, success


class AuditHTTPRoutes:
    """Dispatch validated HTTP requests to application use cases."""

    def __init__(self, application: RemoteAuditApplicationService) -> None:
        self._application = application

    def dispatch(
        self, method: str, path: str, query_string: str,
        headers: dict[str, str], body: bytes, request_id: str,
    ) -> tuple[int, dict[str, str], bytes]:
        if method == "GET" and path == "/v1/audit/health":
            actor = self._authenticate(headers)
            result = self._application.check_health(CheckAuditHealthQuery(actor))
            return json_response(200, {
                "ready": result.ready, "mode": result.mode,
                "request_id": request_id,
            })

        actor = self._authenticate(headers)
        if method == "POST" and path == "/v1/audit/plans":
            payload = strict_object(body)
            if set(payload) != {"idempotency_key", "plan"}:
                raise AuditServiceError(
                    400, "invalid_request", "plan request fields are invalid",
                )
            result = self._application.create_plan(CreatePlanCommand(
                actor=actor,
                idempotency_key=required_string(payload["idempotency_key"]),
                plan=required_object(payload["plan"], "plan"),
            ))
            return json_response(200, success(result, request_id))

        if method == "POST" and path == "/v1/audit/decisions":
            payload = strict_object(body)
            if set(payload) != {
                "idempotency_key", "approval_token", "decision", "evidence",
            }:
                raise AuditServiceError(
                    400, "invalid_request", "decision request fields are invalid",
                )
            result = self._application.record_decision(RecordDecisionCommand(
                actor=actor,
                idempotency_key=required_string(payload["idempotency_key"]),
                approval_token=required_string(payload["approval_token"]),
                decision=required_string(payload["decision"]),
                evidence_envelope=required_object(
                    payload["evidence"], "evidence envelope",
                ),
            ))
            return json_response(200, success(result, request_id))

        if method == "GET" and path.startswith("/v1/audit/idempotency/"):
            key = unquote(path.rsplit("/", 1)[-1])
            result = self._application.lookup_idempotency(
                LookupIdempotencyQuery(actor, key),
            )
            return json_response(200, success(result, request_id))

        if method == "GET" and path == "/v1/audit/events":
            if len(query_string) > 2048:
                raise AuditServiceError(
                    400, "invalid_request", "event query is oversized",
                )
            try:
                query = parse_qs(
                    query_string, strict_parsing=True, max_num_fields=2,
                )
            except ValueError as exc:
                raise AuditServiceError(
                    400, "invalid_request", "event query parameters are malformed",
                ) from exc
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
            offset = decode_cursor(query.get("cursor", [None])[0])
            page = self._application.list_events(ListAuditEventsQuery(
                actor=actor, offset=offset, limit=int(raw_limit),
            ))
            next_cursor = (
                encode_cursor(page.next_offset)
                if page.next_offset is not None else None
            )
            return json_response(200, {
                "events": list(page.events), "next_cursor": next_cursor,
            })

        raise AuditServiceError(404, "not_found", "endpoint was not found")

    def _authenticate(self, headers: dict[str, str]) -> VerifiedGitHubActor:
        authorization = headers.get("authorization", "")
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token or " " in token:
            raise AuditServiceError(
                401, "unauthenticated", "bearer token is required",
            )
        return self._application.authenticate_claim(claim_from_bearer(token))

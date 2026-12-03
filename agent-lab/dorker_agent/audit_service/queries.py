"""Read-only audit query use cases."""

from __future__ import annotations

from .authorization import authorize
from .contracts import (
    AuditEventPage,
    AuditHealthResult,
    CheckAuditHealthQuery,
    ListAuditEventsQuery,
    LookupIdempotencyQuery,
    OperationResult,
)
from .errors import AdapterError, ApplicationError, application_error_from_adapter
from .ports import AuditRepository, AuthorizationPolicy
from .plan_validation import validate_key


class AuditQueryService:
    """Execute audit queries without depending on inbound transport details."""

    def __init__(
        self, *, repository_id: int, repository: AuditRepository,
        authorization_policy: AuthorizationPolicy,
    ) -> None:
        self._repository_id = repository_id
        self._repository = repository
        self._authorization_policy = authorization_policy

    def check_health(self, query: CheckAuditHealthQuery) -> AuditHealthResult:
        authorize(
            self._authorization_policy, self._repository_id,
            query.actor, "read_audit",
        )
        readiness = getattr(self._repository, "readiness", None)
        try:
            ready = (
                readiness(self._repository_id)
                if callable(readiness)
                else self._repository.verify(self._repository_id)
            )
        except AdapterError as exc:
            raise application_error_from_adapter(exc) from exc
        return AuditHealthResult(
            ready=ready,
            mode=getattr(self._repository, "mode", "custom-test-only"),
        )

    def lookup_idempotency(self, query: LookupIdempotencyQuery) -> OperationResult:
        key = validate_key(query.idempotency_key)
        authorize(
            self._authorization_policy, self._repository_id,
            query.actor, "lookup_idempotency",
        )
        try:
            event = self._repository.lookup(self._repository_id, key)
        except AdapterError as exc:
            raise application_error_from_adapter(exc) from exc
        if event is None:
            raise ApplicationError("not_found", "idempotency key was not found")
        return OperationResult.from_event(event, key, True)

    def list_events(self, query: ListAuditEventsQuery) -> AuditEventPage:
        if isinstance(query.offset, bool) or not isinstance(query.offset, int) or query.offset < 0:
            raise ApplicationError("invalid_request", "event offset is invalid")
        if isinstance(query.limit, bool) or not isinstance(query.limit, int) or not 1 <= query.limit <= 1000:
            raise ApplicationError("invalid_request", "event limit must be 1..1000")
        authorize(
            self._authorization_policy, self._repository_id,
            query.actor, "read_audit",
        )
        page_limit = min(query.limit, 10)
        try:
            events = self._repository.list_events(
                self._repository_id, query.offset, page_limit + 1,
            )
        except AdapterError as exc:
            raise application_error_from_adapter(exc) from exc
        next_offset = None
        if len(events) > page_limit:
            events = events[:page_limit]
            next_offset = query.offset + len(events)
        return AuditEventPage(events=tuple(events), next_offset=next_offset)

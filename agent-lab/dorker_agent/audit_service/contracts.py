"""Transport-neutral contracts for remote audit application use cases.

HTTP, WSGI, and serialization concerns belong in inbound adapters. These
commands and results describe application intent and outcomes only.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Mapping, Protocol

from ..artifacts import VerifiedGitHubActor


@dataclass(frozen=True)
class CreatePlanCommand:
    actor: VerifiedGitHubActor
    idempotency_key: str
    plan: Mapping[str, object]


@dataclass(frozen=True)
class RecordDecisionCommand:
    actor: VerifiedGitHubActor
    idempotency_key: str
    approval_token: str
    decision: Literal["approve", "reject"]
    evidence_envelope: Mapping[str, object]


@dataclass(frozen=True)
class CheckAuditHealthQuery:
    actor: VerifiedGitHubActor


@dataclass(frozen=True)
class LookupIdempotencyQuery:
    actor: VerifiedGitHubActor
    idempotency_key: str


@dataclass(frozen=True)
class ListAuditEventsQuery:
    actor: VerifiedGitHubActor
    offset: int
    limit: int


@dataclass(frozen=True)
class OperationResult:
    idempotency_key: str
    event_id: str
    sequence: int
    event_hash: str
    replayed: bool

    @classmethod
    def from_event(
        cls, event: Mapping[str, object], key: str, replayed: bool,
    ) -> OperationResult:
        return cls(
            idempotency_key=key,
            event_id=str(event["event_id"]),
            sequence=int(event["sequence"]),
            event_hash=str(event["event_hash"]),
            replayed=replayed,
        )


@dataclass(frozen=True)
class AuditHealthResult:
    ready: bool
    mode: str


@dataclass(frozen=True)
class AuditEventPage:
    events: tuple[Mapping[str, object], ...]
    next_offset: int | None


class RemoteAuditUseCases(Protocol):
    """Inbound application boundary; implementations must not expose HTTP."""

    def create_plan(self, command: CreatePlanCommand) -> OperationResult: ...

    def record_decision(self, command: RecordDecisionCommand) -> OperationResult: ...

    def check_health(self, query: CheckAuditHealthQuery) -> AuditHealthResult: ...

    def lookup_idempotency(
        self, query: LookupIdempotencyQuery,
    ) -> OperationResult: ...

    def list_events(self, query: ListAuditEventsQuery) -> AuditEventPage: ...

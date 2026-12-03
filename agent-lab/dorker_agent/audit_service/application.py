"""Transport-neutral application service for remote audit use cases."""
from __future__ import annotations

import hashlib
import json
import re

from ..artifacts import GitHubActorClaim, VerifiedGitHubActor
from .contracts import (
    AuditEventPage,
    AuditHealthResult,
    CheckAuditHealthQuery,
    CreatePlanCommand,
    ListAuditEventsQuery,
    LookupIdempotencyQuery,
    OperationResult,
    RecordDecisionCommand,
)
from .errors import ApplicationError, AuditServiceError
from .events import _canonical_hash
from .models import AuthorizationResult, VerifiedApprovalEvidence
from .ports import (
    ApprovalEvidenceVerifier,
    AuditRepository,
    AuthorizationPolicy,
    IdentityVerifier,
)
from .policies import (
    DefaultDenyApprovalEvidenceVerifier,
    DefaultDenyAuthorizationPolicy,
)

_KEY = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")


def _from_adapter_error(error: AuditServiceError) -> ApplicationError:
    """Remove transport status while preserving the stable failure contract."""
    return ApplicationError(error.code, str(error), retryable=error.retryable)


def _validate_plan(value: object) -> tuple[str, dict[str, object]]:
    if not isinstance(value, dict) or set(value) != {
        "approval_token", "cutoff_unix_ns", "total_bytes", "candidates",
    }:
        raise ApplicationError("invalid_request", "plan fields do not match contract")
    token = value["approval_token"]
    cutoff = value["cutoff_unix_ns"]
    total = value["total_bytes"]
    candidates = value["candidates"]
    if not isinstance(token, str) or not _DIGEST.fullmatch(token):
        raise ApplicationError("invalid_request", "approval_token is invalid")
    if isinstance(cutoff, bool) or not isinstance(cutoff, int) or cutoff < 0:
        raise ApplicationError("invalid_request", "cutoff_unix_ns is invalid")
    if isinstance(total, bool) or not isinstance(total, int) or total < 0:
        raise ApplicationError("invalid_request", "total_bytes is invalid")
    if not isinstance(candidates, list) or len(candidates) > 100:
        raise ApplicationError("invalid_request", "candidates must contain at most 100 items")
    normalized = []
    seen = set()
    for item in candidates:
        if not isinstance(item, dict) or set(item) != {"sha256", "size_bytes", "mtime_unix_ns"}:
            raise ApplicationError("invalid_request", "candidate fields are invalid")
        digest, size, mtime = item["sha256"], item["size_bytes"], item["mtime_unix_ns"]
        if not isinstance(digest, str) or not _DIGEST.fullmatch(digest) or digest in seen:
            raise ApplicationError("invalid_request", "candidate digest is invalid or duplicated")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ApplicationError("invalid_request", "candidate size_bytes is invalid")
        if isinstance(mtime, bool) or not isinstance(mtime, int) or mtime < 0 or mtime > cutoff:
            raise ApplicationError("invalid_request", "candidate mtime_unix_ns is invalid")
        seen.add(digest)
        normalized.append({"sha256": digest, "size_bytes": size, "mtime_unix_ns": mtime})
    if normalized != sorted(normalized, key=lambda row: (row["mtime_unix_ns"], row["sha256"])):
        raise ApplicationError("invalid_request", "candidates are not canonically ordered")
    if sum(row["size_bytes"] for row in normalized) != total:
        raise ApplicationError("invalid_request", "total_bytes does not match candidates")
    plan_payload = {"cutoff_unix_ns": cutoff, "candidates": normalized}
    digest = hashlib.sha256(json.dumps(
        plan_payload, sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")).hexdigest()
    if digest != token:
        raise ApplicationError("integrity_violation", "approval token does not match plan")
    return token, {
        "approval_token": token, "cutoff_unix_ns": cutoff,
        "total_bytes": total, "candidates": normalized,
    }


class RemoteAuditApplicationService:
    """Coordinates audit use cases through application-facing ports."""

    def __init__(
        self, *, repository_id: int, identity_verifier: IdentityVerifier,
        repository: AuditRepository,
        authorization_policy: AuthorizationPolicy | None = None,
        approval_evidence_verifier: ApprovalEvidenceVerifier | None = None,
    ) -> None:
        if isinstance(repository_id, bool) or not isinstance(repository_id, int) or repository_id < 1:
            raise ValueError("repository_id must be a positive integer")
        if not callable(getattr(identity_verifier, "verify", None)):
            raise TypeError("identity_verifier must expose verify()")
        for method in ("append", "lookup", "list_events", "verify"):
            if not callable(getattr(repository, method, None)):
                raise TypeError(f"repository must expose {method}()")
        if authorization_policy is not None and not callable(getattr(authorization_policy, "authorize", None)):
            raise TypeError("authorization_policy must expose authorize()")
        if approval_evidence_verifier is not None and not callable(getattr(approval_evidence_verifier, "verify", None)):
            raise TypeError("approval_evidence_verifier must expose verify()")
        self._repository_id = repository_id
        self._identity_verifier = identity_verifier
        self._repository = repository
        self._authorization_policy = authorization_policy or DefaultDenyAuthorizationPolicy()
        self._approval_evidence_verifier = (
            approval_evidence_verifier or DefaultDenyApprovalEvidenceVerifier()
        )

    def authenticate_claim(self, claim: GitHubActorClaim) -> VerifiedGitHubActor:
        try:
            actor = self._identity_verifier.verify(claim)
        except AuditServiceError as exc:
            raise _from_adapter_error(exc) from exc
        if not isinstance(actor, VerifiedGitHubActor):
            raise ApplicationError(
                "unauthenticated", "identity verifier returned invalid actor",
            )
        return actor

    def create_plan(self, command: CreatePlanCommand) -> OperationResult:
        key = self._validate_key(command.idempotency_key)
        token, plan = _validate_plan(dict(command.plan))
        operation = {
            "api_version": "v1", "operation": "record_plan",
            "repository_id": self._repository_id, "actor_id": command.actor.github_id,
            "payload": {"idempotency_key": key, "plan": plan},
        }
        self._authorize(command.actor, "create_plan", token)
        try:
            event, replayed = self._repository.append(
                repository_id=self._repository_id, idempotency_key=key,
                request_hash=_canonical_hash(operation), event_type="gc_plan_created",
                actor=command.actor, details=plan, approval_token=token,
            )
        except AuditServiceError as exc:
            raise _from_adapter_error(exc) from exc
        return self._operation_result(event, key, replayed)

    def record_decision(self, command: RecordDecisionCommand) -> OperationResult:
        key = self._validate_key(command.idempotency_key)
        token, decision = command.approval_token, command.decision
        if not isinstance(token, str) or not _DIGEST.fullmatch(token):
            raise ApplicationError("invalid_request", "approval_token is invalid")
        if decision not in ("approve", "reject"):
            raise ApplicationError("invalid_request", "decision must be approve or reject")
        evidence_envelope = dict(command.evidence_envelope)
        operation = {
            "api_version": "v1", "operation": "record_decision",
            "repository_id": self._repository_id, "actor_id": command.actor.github_id,
            "payload": {
                "idempotency_key": key, "approval_token": token,
                "decision": decision, "evidence": evidence_envelope,
            },
        }
        authorization = self._authorize(command.actor, decision, token)
        try:
            verified_evidence = self._approval_evidence_verifier.verify(
                envelope=evidence_envelope, repository_id=self._repository_id,
                plan_token=token, decision=decision, actor=command.actor,
            )
        except AuditServiceError as exc:
            raise _from_adapter_error(exc) from exc
        except Exception as exc:
            raise ApplicationError(
                "approval_evidence_unavailable",
                "approval evidence could not be verified", retryable=True,
            ) from exc
        if (
            not isinstance(verified_evidence, VerifiedApprovalEvidence)
            or verified_evidence.repository_id != self._repository_id
            or verified_evidence.plan_token != token
            or verified_evidence.decision != decision
            or verified_evidence.reviewer_actor_id != command.actor.github_id
            or not verified_evidence.issuer or not verified_evidence.evidence_id
            or not _DIGEST.fullmatch(verified_evidence.evidence_digest)
        ):
            raise ApplicationError(
                "invalid_approval_evidence",
                "verified evidence does not match this decision",
            )
        try:
            event, replayed = self._repository.append(
                repository_id=self._repository_id, idempotency_key=key,
                request_hash=_canonical_hash(operation),
                event_type="gc_plan_approved" if decision == "approve" else "gc_plan_rejected",
                actor=command.actor,
                details={"approval_token": token, "decision": decision},
                approval_token=token, approval_evidence=verified_evidence,
                authorization=authorization,
            )
        except AuditServiceError as exc:
            raise _from_adapter_error(exc) from exc
        return self._operation_result(event, key, replayed)

    def check_health(self, query: CheckAuditHealthQuery) -> AuditHealthResult:
        self._authorize(query.actor, "read_audit")
        readiness = getattr(self._repository, "readiness", None)
        try:
            ready = (
                readiness(self._repository_id)
                if callable(readiness)
                else self._repository.verify(self._repository_id)
            )
        except AuditServiceError as exc:
            raise _from_adapter_error(exc) from exc
        return AuditHealthResult(
            ready=ready,
            mode=getattr(self._repository, "mode", "custom-test-only"),
        )

    def lookup_idempotency(self, query: LookupIdempotencyQuery) -> OperationResult:
        key = self._validate_key(query.idempotency_key)
        self._authorize(query.actor, "lookup_idempotency")
        try:
            event = self._repository.lookup(self._repository_id, key)
        except AuditServiceError as exc:
            raise _from_adapter_error(exc) from exc
        if event is None:
            raise ApplicationError("not_found", "idempotency key was not found")
        return self._operation_result(event, key, True)

    def list_events(self, query: ListAuditEventsQuery) -> AuditEventPage:
        if isinstance(query.offset, bool) or not isinstance(query.offset, int) or query.offset < 0:
            raise ApplicationError("invalid_request", "event offset is invalid")
        if isinstance(query.limit, bool) or not isinstance(query.limit, int) or not 1 <= query.limit <= 1000:
            raise ApplicationError("invalid_request", "event limit must be 1..1000")
        self._authorize(query.actor, "read_audit")
        page_limit = min(query.limit, 10)
        try:
            events = self._repository.list_events(
                self._repository_id, query.offset, page_limit + 1,
            )
        except AuditServiceError as exc:
            raise _from_adapter_error(exc) from exc
        next_offset = None
        if len(events) > page_limit:
            events = events[:page_limit]
            next_offset = query.offset + len(events)
        return AuditEventPage(events=tuple(events), next_offset=next_offset)

    def _authorize(
        self, actor: VerifiedGitHubActor, operation: str,
        plan_token: str | None = None,
    ) -> AuthorizationResult:
        try:
            result = self._authorization_policy.authorize(
                actor=actor, operation=operation,
                repository_id=self._repository_id, plan_token=plan_token,
            )
        except Exception as exc:
            raise ApplicationError(
                "authorization_unavailable",
                "authorization policy could not be evaluated", retryable=True,
            ) from exc
        if (
            not isinstance(result, AuthorizationResult)
            or type(result.allowed) is not bool
            or not isinstance(result.decision_id, str) or not result.decision_id
            or not isinstance(result.policy_version, str) or not result.policy_version
        ):
            raise ApplicationError(
                "authorization_unavailable",
                "authorization policy returned an invalid result", retryable=True,
            )
        if not result.allowed:
            raise ApplicationError("forbidden", "operation is not authorized")
        return result

    @staticmethod
    def _validate_key(value: object) -> str:
        if not isinstance(value, str) or not _KEY.fullmatch(value):
            raise ApplicationError("invalid_request", "idempotency key is invalid")
        return value

    @staticmethod
    def _operation_result(
        event: dict[str, object], key: str, replayed: bool,
    ) -> OperationResult:
        return OperationResult(
            idempotency_key=key,
            event_id=str(event["event_id"]),
            sequence=int(event["sequence"]),
            event_hash=str(event["event_hash"]),
            replayed=replayed,
        )

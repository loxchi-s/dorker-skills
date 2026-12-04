"""Command use cases for creating plans and recording decisions."""

from __future__ import annotations

from ..artifacts import VerifiedGitHubActor
from .authorization import authorize
from .contracts import CreatePlanCommand, OperationResult, RecordDecisionCommand
from .errors import (
    AdapterError,
    ApplicationError,
    application_error_from_adapter,
)
from .events import canonical_hash
from .models import VerifiedApprovalEvidence
from .ports import (
    ApprovalEvidenceVerifier,
    AuditRepository,
    AuthorizationPolicy,
)
from .plan_validation import is_digest, validate_key, validate_plan


class AuditCommandService:
    """Execute state-changing audit use cases through outbound ports."""

    def __init__(
        self, *, repository_id: int, repository: AuditRepository,
        authorization_policy: AuthorizationPolicy,
        approval_evidence_verifier: ApprovalEvidenceVerifier,
    ) -> None:
        self._repository_id = repository_id
        self._repository = repository
        self._authorization_policy = authorization_policy
        self._approval_evidence_verifier = approval_evidence_verifier

    def create_plan(self, command: CreatePlanCommand) -> OperationResult:
        key = validate_key(command.idempotency_key)
        token, plan = validate_plan(dict(command.plan))
        operation = {
            "api_version": "v1", "operation": "record_plan",
            "repository_id": self._repository_id,
            "actor_id": command.actor.github_id,
            "payload": {"idempotency_key": key, "plan": plan},
        }
        authorize(
            self._authorization_policy, self._repository_id,
            command.actor, "create_plan", token,
        )
        try:
            event, replayed = self._repository.append(
                repository_id=self._repository_id,
                idempotency_key=key,
                request_hash=canonical_hash(operation),
                event_type="gc_plan_created",
                actor=command.actor,
                details=plan,
                approval_token=token,
            )
        except AdapterError as exc:
            raise application_error_from_adapter(exc) from exc
        return OperationResult.from_event(event, key, replayed)

    def record_decision(self, command: RecordDecisionCommand) -> OperationResult:
        key = validate_key(command.idempotency_key)
        token, decision = command.approval_token, command.decision
        if not is_digest(token):
            raise ApplicationError("invalid_request", "approval_token is invalid")
        if decision not in ("approve", "reject"):
            raise ApplicationError("invalid_request", "decision must be approve or reject")

        evidence_envelope = dict(command.evidence_envelope)
        operation = {
            "api_version": "v1", "operation": "record_decision",
            "repository_id": self._repository_id,
            "actor_id": command.actor.github_id,
            "payload": {
                "idempotency_key": key,
                "approval_token": token,
                "decision": decision,
                "evidence": evidence_envelope,
            },
        }
        authorization = authorize(
            self._authorization_policy, self._repository_id,
            command.actor, decision, token,
        )
        try:
            verified_evidence = self._approval_evidence_verifier.verify(
                envelope=evidence_envelope,
                repository_id=self._repository_id,
                plan_token=token,
                decision=decision,
                actor=command.actor,
            )
        except AdapterError as exc:
            raise application_error_from_adapter(exc) from exc
        except ApplicationError:
            raise
        except Exception as exc:
            raise ApplicationError(
                "approval_evidence_unavailable",
                "approval evidence could not be verified",
                retryable=True,
            ) from exc

        if not self._valid_evidence(verified_evidence, command.actor, token, decision):
            raise ApplicationError(
                "invalid_approval_evidence",
                "verified evidence does not match this decision",
            )
        try:
            event, replayed = self._repository.append(
                repository_id=self._repository_id,
                idempotency_key=key,
                request_hash=canonical_hash(operation),
                event_type="gc_plan_approved" if decision == "approve" else "gc_plan_rejected",
                actor=command.actor,
                details={"approval_token": token, "decision": decision},
                approval_token=token,
                approval_evidence=verified_evidence,
                authorization=authorization,
            )
        except AdapterError as exc:
            raise application_error_from_adapter(exc) from exc
        return OperationResult.from_event(event, key, replayed)

    def _valid_evidence(
        self, evidence: object, actor: VerifiedGitHubActor,
        token: str, decision: str,
    ) -> bool:
        return (
            isinstance(evidence, VerifiedApprovalEvidence)
            and evidence.repository_id == self._repository_id
            and evidence.plan_token == token
            and evidence.decision == decision
            and evidence.reviewer_actor_id == actor.github_id
            and bool(evidence.issuer)
            and bool(evidence.evidence_id)
            and is_digest(evidence.evidence_digest)
        )

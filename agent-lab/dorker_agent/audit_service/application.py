"""Transport-neutral application facade for remote audit use cases."""

from __future__ import annotations

from ..artifacts import GitHubActorClaim, VerifiedGitHubActor
from .authorization import authorize
from .commands import AuditCommandService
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
from .errors import (
    AdapterError,
    ApplicationError,
    application_error_from_adapter,
)
from .plan_validation import validate_key, validate_plan as _validate_plan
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
from .queries import AuditQueryService


_from_adapter_error = application_error_from_adapter


class RemoteAuditApplicationService:
    """Compose command and query use cases behind one stable application API."""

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
        if authorization_policy is not None and not callable(
            getattr(authorization_policy, "authorize", None)
        ):
            raise TypeError("authorization_policy must expose authorize()")
        if approval_evidence_verifier is not None and not callable(
            getattr(approval_evidence_verifier, "verify", None)
        ):
            raise TypeError("approval_evidence_verifier must expose verify()")

        policy = (
            authorization_policy
            if authorization_policy is not None
            else DefaultDenyAuthorizationPolicy()
        )
        evidence_verifier = (
            approval_evidence_verifier
            if approval_evidence_verifier is not None
            else DefaultDenyApprovalEvidenceVerifier()
        )
        self._repository_id = repository_id
        self._repository = repository
        self._identity_verifier = identity_verifier
        self._authorization_policy = policy
        self._commands = AuditCommandService(
            repository_id=repository_id,
            repository=repository,
            authorization_policy=policy,
            approval_evidence_verifier=evidence_verifier,
        )
        self._queries = AuditQueryService(
            repository_id=repository_id,
            repository=repository,
            authorization_policy=policy,
        )

    def authenticate_claim(self, claim: GitHubActorClaim) -> VerifiedGitHubActor:
        try:
            actor = self._identity_verifier.verify(claim)
        except AdapterError as exc:
            raise application_error_from_adapter(exc) from exc
        if not isinstance(actor, VerifiedGitHubActor):
            raise ApplicationError(
                "unauthenticated", "identity verifier returned invalid actor",
            )
        return actor

    def create_plan(self, command: CreatePlanCommand) -> OperationResult:
        return self._commands.create_plan(command)

    def record_decision(self, command: RecordDecisionCommand) -> OperationResult:
        return self._commands.record_decision(command)

    def check_health(self, query: CheckAuditHealthQuery) -> AuditHealthResult:
        return self._queries.check_health(query)

    def lookup_idempotency(self, query: LookupIdempotencyQuery) -> OperationResult:
        return self._queries.lookup_idempotency(query)

    def list_events(self, query: ListAuditEventsQuery) -> AuditEventPage:
        return self._queries.list_events(query)

    def _authorize(
        self, actor: VerifiedGitHubActor, operation: str,
        plan_token: str | None = None,
    ):
        return authorize(
            self._authorization_policy, self._repository_id,
            actor, operation, plan_token,
        )

    @staticmethod
    def _validate_key(value: object) -> str:
        return validate_key(value)

    @staticmethod
    def _operation_result(
        event: dict[str, object], key: str, replayed: bool,
    ) -> OperationResult:
        return OperationResult.from_event(event, key, replayed)

"""Ports required by the remote audit application service.

These protocols describe application-facing capabilities. Concrete identity,
repository, and rate-limit adapters remain outside this package.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

from .models import AuthorizationResult, VerifiedApprovalEvidence

if TYPE_CHECKING:
    from ..artifacts import GitHubActorClaim, VerifiedGitHubActor


class IdentityVerifier(Protocol):
    def verify(self, claim: GitHubActorClaim) -> VerifiedGitHubActor: ...


class ApprovalEvidenceVerifier(Protocol):
    def verify(
        self, *, envelope: dict[str, object], repository_id: int,
        plan_token: str, decision: str, actor: VerifiedGitHubActor,
    ) -> VerifiedApprovalEvidence: ...


class AuthorizationPolicy(Protocol):
    def authorize(
        self, *, actor: VerifiedGitHubActor, operation: str,
        repository_id: int, plan_token: str | None,
    ) -> AuthorizationResult: ...


class AuditRepository(Protocol):
    mode: str

    def append(
        self, *, repository_id: int, idempotency_key: str, request_hash: str,
        event_type: str, actor: VerifiedGitHubActor, details: dict[str, object],
        approval_token: str | None,
        approval_evidence: VerifiedApprovalEvidence | None = None,
        authorization: AuthorizationResult | None = None,
    ) -> tuple[dict[str, object], bool]: ...

    def lookup(
        self, repository_id: int, idempotency_key: str,
    ) -> dict[str, object] | None: ...

    def list_events(
        self, repository_id: int, offset: int, limit: int,
    ) -> list[dict[str, object]]: ...

    def verify(self, repository_id: int) -> bool: ...


class RateLimiterPort(Protocol):
    def allow(self, client_key: str) -> tuple[bool, int]: ...

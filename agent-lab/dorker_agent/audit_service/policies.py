"""Safe default-deny policies for the remote audit application service."""

from __future__ import annotations

from typing import TYPE_CHECKING

from .errors import AuditServiceError
from .models import AuthorizationResult, VerifiedApprovalEvidence

if TYPE_CHECKING:
    from ..artifacts import VerifiedGitHubActor


class DefaultDenyApprovalEvidenceVerifier:
    """Reject approval until an independently verified evidence adapter exists."""

    def verify(
        self,
        *,
        envelope: dict[str, object],
        repository_id: int,
        plan_token: str,
        decision: str,
        actor: VerifiedGitHubActor,
    ) -> VerifiedApprovalEvidence:
        raise AuditServiceError(
            403,
            "approval_evidence_required",
            "independent approval evidence is not configured",
        )


class DefaultDenyAuthorizationPolicy:
    """Deny authenticated operations until an explicit policy is configured."""

    def authorize(
        self,
        *,
        actor: VerifiedGitHubActor,
        operation: str,
        repository_id: int,
        plan_token: str | None,
    ) -> AuthorizationResult:
        return AuthorizationResult(
            allowed=False,
            decision_id="policy-unconfigured",
            policy_version="default-deny-v1",
        )

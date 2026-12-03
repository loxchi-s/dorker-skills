"""Safe default-deny policies for the remote audit application service."""

from __future__ import annotations

from .errors import AuditServiceError
from .models import AuthorizationResult, VerifiedApprovalEvidence


class DefaultDenyApprovalEvidenceVerifier:
    """Reject approval until an independently verified evidence adapter exists."""

    def verify(self, **kwargs: object) -> VerifiedApprovalEvidence:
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
        actor: object,
        operation: str,
        repository_id: int,
        plan_token: str | None,
    ) -> AuthorizationResult:
        return AuthorizationResult(
            allowed=False,
            decision_id="policy-unconfigured",
            policy_version="default-deny-v1",
        )

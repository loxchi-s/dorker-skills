"""Compatibility facade and composition root for remote audit service."""
from __future__ import annotations

from .artifacts import GitHubActorClaim, VerifiedGitHubActor
from .github_oidc import OIDCVerificationError
from .audit_service.errors import AuditServiceError
from .audit_service.constants import MAX_REQUEST_BODY_BYTES, ZERO_HASH as _ZERO_HASH
from .audit_service.events import _canonical_hash, _event_hash
from .audit_service.repositories.memory import InMemoryAuditRepository
from .audit_service.repositories.sqlite import SQLiteAuditRepository
from .audit_service.models import AuthorizationResult, VerifiedApprovalEvidence
from .audit_service.ports import (
    ApprovalEvidenceVerifier,
    AuditRepository,
    AuthorizationPolicy,
    IdentityVerifier,
    RateLimiterPort,
)
from .audit_service.rate_limiters import (
    RequestRateLimiter,
    SQLiteRequestRateLimiter,
)
from .audit_service.application import (
    RemoteAuditApplicationService,
    _claim_from_bearer,
    _strict_object,
    _validate_plan,
)
from .audit_service.adapters.wsgi import RemoteAuditWSGIAdapter

_MAX_BODY_BYTES = MAX_REQUEST_BODY_BYTES


class _OIDCIdentityVerifierAdapter:
    def __init__(self, verifier: IdentityVerifier) -> None:
        if not callable(getattr(verifier, "verify", None)):
            raise TypeError("identity_verifier must expose verify()")
        self._verifier = verifier

    def verify(self, claim):
        try:
            return self._verifier.verify(claim)
        except OIDCVerificationError as exc:
            raise AuditServiceError(
                401, "unauthenticated", "OIDC identity could not be verified",
            ) from exc


class RemoteAuditService(RemoteAuditApplicationService):
    """Backward-compatible WSGI facade over the audit application service."""

    def __init__(
        self, *, repository_id: int, identity_verifier: IdentityVerifier,
        repository: AuditRepository,
        authorization_policy: AuthorizationPolicy | None = None,
        approval_evidence_verifier: ApprovalEvidenceVerifier | None = None,
        request_rate_limiter: RateLimiterPort | None = None,
        request_timeout_seconds: float = 8.0,
    ) -> None:
        super().__init__(
            repository_id=repository_id,
            identity_verifier=_OIDCIdentityVerifierAdapter(identity_verifier),
            repository=repository,
            authorization_policy=authorization_policy,
            approval_evidence_verifier=approval_evidence_verifier,
        )
        if request_rate_limiter is not None and not callable(getattr(request_rate_limiter, "allow", None)):
            raise TypeError("request_rate_limiter must expose allow()")
        if isinstance(request_timeout_seconds, bool) or not isinstance(request_timeout_seconds, (int, float)) or not 0 < request_timeout_seconds <= 30:
            raise ValueError("request_timeout_seconds must be in (0, 30]")
        self._wsgi_adapter = RemoteAuditWSGIAdapter(
            handle=self.handle,
            error_response=self._error,
            request_rate_limiter=request_rate_limiter or RequestRateLimiter(),
            request_timeout_seconds=float(request_timeout_seconds),
        )

    def __call__(self, environ, start_response):
        return self._wsgi_adapter(environ, start_response)

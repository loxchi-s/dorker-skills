"""Regression tests for application dependency composition and policy errors."""

from __future__ import annotations

import unittest

from dorker_agent.artifacts import GitHubActorClaim, VerifiedGitHubActor
from dorker_agent.audit_service.application import RemoteAuditApplicationService
from dorker_agent.audit_service.authorization import authorize
from dorker_agent.audit_service.errors import (
    AdapterError,
    ApplicationError,
)
from dorker_agent.audit_service.models import AuthorizationResult
from dorker_agent.audit_service.repositories.memory import InMemoryAuditRepository


class _FalseyPolicy:
    def __bool__(self):
        return False

    def authorize(self, **kwargs):
        return AuthorizationResult(True, "decision-1", "test-v1")


class _FalseyEvidenceVerifier:
    def __bool__(self):
        return False

    def verify(self, **kwargs):
        raise AssertionError("not called in this composition test")


class _IdentityVerifier:
    def verify(self, claim: GitHubActorClaim) -> VerifiedGitHubActor:
        return VerifiedGitHubActor(claim.github_id, claim.login)


class AuthorizationBoundaryTests(unittest.TestCase):
    def test_falsey_dependencies_are_not_replaced_by_default_deny(self):
        policy = _FalseyPolicy()
        verifier = _FalseyEvidenceVerifier()
        application = RemoteAuditApplicationService(
            repository_id=1450173940,
            identity_verifier=_IdentityVerifier(),
            repository=InMemoryAuditRepository(),
            authorization_policy=policy,
            approval_evidence_verifier=verifier,
        )

        self.assertIs(application._authorization_policy, policy)
        self.assertIs(application._commands._approval_evidence_verifier, verifier)

    def test_application_error_from_policy_is_preserved(self):
        expected = ApplicationError(
            "policy_rejected", "policy supplied a domain failure", retryable=False,
        )

        class Policy:
            def authorize(self, **kwargs):
                raise expected

        with self.assertRaises(ApplicationError) as raised:
            authorize(Policy(), 1450173940, VerifiedGitHubActor(101, "reviewer"), "read")

        self.assertIs(raised.exception, expected)
        self.assertEqual(raised.exception.code, "policy_rejected")
        self.assertFalse(raised.exception.retryable)

    def test_adapter_error_from_policy_is_translated(self):
        class Policy:
            def authorize(self, **kwargs):
                raise AdapterError(
                    "policy_store_unavailable", "policy store unavailable",
                    retryable=True,
                )

        with self.assertRaises(ApplicationError) as raised:
            authorize(Policy(), 1450173940, VerifiedGitHubActor(101, "reviewer"), "read")

        self.assertEqual(raised.exception.code, "policy_store_unavailable")
        self.assertTrue(raised.exception.retryable)
        self.assertFalse(hasattr(raised.exception, "status"))

    def test_unexpected_policy_error_becomes_retryable_unavailable(self):
        class Policy:
            def authorize(self, **kwargs):
                raise RuntimeError("unexpected adapter defect")

        with self.assertRaises(ApplicationError) as raised:
            authorize(Policy(), 1450173940, VerifiedGitHubActor(101, "reviewer"), "read")

        self.assertEqual(raised.exception.code, "authorization_unavailable")
        self.assertTrue(raised.exception.retryable)


if __name__ == "__main__":
    unittest.main()

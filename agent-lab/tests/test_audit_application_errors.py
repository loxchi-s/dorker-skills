from __future__ import annotations

import base64
import json
import unittest

from dorker_agent.artifacts import VerifiedGitHubActor
from dorker_agent.audit_service.adapters.http import RemoteAuditHTTPAdapter
from dorker_agent.audit_service.errors import ApplicationError
from dorker_agent.audit_service.repositories.memory import InMemoryAuditRepository


class _IdentityVerifier:
    def verify(self, claim):
        return VerifiedGitHubActor(claim.actor_id, claim.actor_login)


class _AllowPolicy:
    def authorize(self, **kwargs):
        from dorker_agent.audit_service.models import AuthorizationResult
        return AuthorizationResult(
            allowed=True, decision_id="decision-1", policy_version="test-v1",
        )


class _FakeApplication:
    def authenticate_claim(self, claim):
        return VerifiedGitHubActor(claim.actor_id, claim.actor_login)

    def create_plan(self, command):
        raise ApplicationError(
            "invalid_request", "plan is invalid", retryable=False,
        )


class ApplicationErrorBoundaryTests(unittest.TestCase):
    def test_application_error_has_no_http_status(self):
        error = ApplicationError(
            "invalid_request", "invalid plan", retryable=False,
        )
        self.assertEqual(error.code, "invalid_request")
        self.assertEqual(str(error), "invalid plan")
        self.assertFalse(error.retryable)
        self.assertFalse(hasattr(error, "status"))

    def test_application_validation_raises_status_free_error(self):
        from dorker_agent.audit_service.application import (
            RemoteAuditApplicationService,
        )

        application = RemoteAuditApplicationService(
            repository_id=1450173940,
            identity_verifier=_IdentityVerifier(),
            repository=InMemoryAuditRepository(),
            authorization_policy=_AllowPolicy(),
        )
        actor = VerifiedGitHubActor(101, "reviewer")
        with self.assertRaises(ApplicationError) as raised:
            application.create_plan(
                __import__(
                    "dorker_agent.audit_service.contracts",
                    fromlist=["CreatePlanCommand"],
                ).CreatePlanCommand(
                    actor=actor,
                    idempotency_key="invalid-plan",
                    plan={},
                ),
            )
        self.assertEqual(raised.exception.code, "invalid_request")
        self.assertFalse(hasattr(raised.exception, "status"))

    def test_http_adapter_maps_application_error_code_to_status(self):
        token_payload = base64.urlsafe_b64encode(
            json.dumps({"actor_id": 101, "actor": "reviewer"}).encode(),
        ).rstrip(b"=").decode()
        adapter = RemoteAuditHTTPAdapter(_FakeApplication())
        status, headers, body = adapter.handle(
            "POST",
            "/v1/audit/plans",
            {"Authorization": f"Bearer x.{token_payload}.x"},
            json.dumps({
                "idempotency_key": "plan-1",
                "plan": {},
            }).encode(),
        )
        self.assertEqual(status, 400)
        self.assertEqual(headers["Content-Type"], "application/json")
        error = json.loads(body)["error"]
        self.assertEqual(error["code"], "invalid_request")
        self.assertFalse(error["retryable"])


if __name__ == "__main__":
    unittest.main()

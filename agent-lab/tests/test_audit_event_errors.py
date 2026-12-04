"""Transport-neutral error contracts for audit event and policy code."""

import json

from dorker_agent.artifacts import VerifiedGitHubActor
from dorker_agent.audit_service.errors import ApplicationError
from dorker_agent.audit_service.events import build_audit_event, canonical_hash
from dorker_agent.audit_service.policies import DefaultDenyApprovalEvidenceVerifier
from dorker_agent.remote_audit_service import RemoteAuditService
from audit_service_test_support import (
    RemoteAuditServiceTestBase,
    TestIdentityVerifier,
    TestAllowAuthorizationPolicy,
)


class AuditEventErrorTests(RemoteAuditServiceTestBase):
    def test_canonical_hash_failure_has_no_transport_status(self):
        with self.assertRaises(ApplicationError) as raised:
            canonical_hash({"invalid": object()})
        self.assertEqual(raised.exception.code, "invalid_request")
        self.assertFalse(hasattr(raised.exception, "status"))

    def test_event_builder_failure_has_no_transport_status(self):
        with self.assertRaises(ApplicationError) as raised:
            build_audit_event(
                sequence=2,
                previous_hash="0" * 64,
                event_type="gc_plan_approved",
                actor=VerifiedGitHubActor(202, "approver"),
                details={},
                idempotency_key="decision",
                request_hash="a" * 64,
                approval_evidence=None,
                authorization=None,
            )
        self.assertEqual(raised.exception.code, "approval_evidence_required")
        self.assertFalse(hasattr(raised.exception, "status"))

    def test_default_deny_verifier_preserves_application_error(self):
        verifier = DefaultDenyApprovalEvidenceVerifier()
        with self.assertRaises(ApplicationError) as raised:
            verifier.verify(
                envelope={},
                repository_id=1450173940,
                plan_token="a" * 64,
                decision="approve",
                actor=VerifiedGitHubActor(202, "approver"),
            )
        self.assertEqual(raised.exception.code, "approval_evidence_required")
        self.assertFalse(hasattr(raised.exception, "status"))

    def test_default_deny_error_maps_to_http_403(self):
        service = RemoteAuditService(
            repository_id=1450173940,
            identity_verifier=TestIdentityVerifier(),
            repository=self.repository,
            authorization_policy=TestAllowAuthorizationPolicy(),
        )
        plan = self.make_plan()
        status, _, payload = service.handle(
            "POST", "/v1/audit/plans",
            {"Authorization": f"Bearer {self.creator}"},
            json.dumps({"idempotency_key": "plan", "plan": plan}).encode(),
        )
        self.assertEqual(status, 200)

        status, _, payload = service.handle(
            "POST", "/v1/audit/decisions",
            {"Authorization": f"Bearer {self.approver_a}"},
            json.dumps({
                "idempotency_key": "decision",
                "approval_token": plan["approval_token"],
                "decision": "approve",
                "evidence": {"proof": "test-only"},
            }).encode(),
        )
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(payload)["error"]["code"], "approval_evidence_required")

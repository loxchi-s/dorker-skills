"""Read/query use-case tests for the remote audit service."""

import json

from dorker_agent.remote_audit import RemoteAuditHttpClient
from dorker_agent.remote_audit_service import RemoteAuditService
from audit_service_test_support import RemoteAuditServiceTestBase, TestIdentityVerifier


class AuditQueryTests(RemoteAuditServiceTestBase):
    def test_event_pagination_hash_chain_and_idempotency_lookup(self):
        _, plan_result = self.create_plan()
        plan = self.make_plan()
        self.request(
            "POST", "/v1/audit/decisions", token=self.approver_a,
            body={"idempotency_key": "decision-a", "approval_token": plan["approval_token"], "decision": "approve"},
        )
        status, first_page = self.request(
            "GET", "/v1/audit/events?limit=1", token=self.creator,
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(first_page["events"]), 1)
        cursor = first_page["next_cursor"]
        status, second_page = self.request(
            "GET", f"/v1/audit/events?limit=1&cursor={cursor}", token=self.creator,
        )
        self.assertEqual(status, 200)
        self.assertIsNone(second_page["next_cursor"])
        all_events = first_page["events"] + second_page["events"]
        self.assertTrue(RemoteAuditHttpClient.verify_event_chain(all_events))

        status, lookup = self.request(
            "GET", "/v1/audit/idempotency/plan-key", token=self.creator,
        )
        self.assertEqual(status, 200)
        self.assertEqual(lookup["event_hash"], plan_result["event_hash"])
        self.assertTrue(lookup["replayed"])


    def test_event_page_is_server_bounded_even_when_client_requests_1000(self):
        for index in range(11):
            digest = f"{index + 1:064x}"
            status, _ = self.create_plan(
                key=f"plan-{index}", plan=self.make_plan(digest=digest),
            )
            self.assertEqual(status, 200)
        status, page = self.request(
            "GET", "/v1/audit/events?limit=1000", token=self.creator,
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(page["events"]), 10)
        self.assertIsNotNone(page["next_cursor"])

    def test_default_policy_denies_authenticated_operations_without_mutation(self):
        service = RemoteAuditService(
            repository_id=1450173940,
            identity_verifier=TestIdentityVerifier(),
            repository=self.repository,
        )
        status, headers, payload = service.handle(
            "GET", "/v1/audit/events",
            {"Authorization": f"Bearer {self.creator}"}, b"",
        )
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(payload)["error"]["code"], "forbidden")
        plan_status, plan_headers, plan_payload = service.handle(
            "POST", "/v1/audit/plans",
            {"Authorization": f"Bearer {self.creator}"},
            json.dumps({"idempotency_key": "denied-plan", "plan": self.make_plan()}).encode(),
        )
        self.assertEqual(plan_status, 403)
        self.assertEqual(json.loads(plan_payload)["error"]["code"], "forbidden")
        self.assertEqual(self.repository.list_events(1450173940, 0, 10), [])

    def test_authorization_policy_exception_fails_closed(self):
        class BrokenPolicy:
            def authorize(self, **kwargs):
                raise RuntimeError("policy backend unavailable")

        service = RemoteAuditService(
            repository_id=1450173940,
            identity_verifier=TestIdentityVerifier(),
            repository=self.repository,
            authorization_policy=BrokenPolicy(),
        )
        status, headers, payload = service.handle(
            "GET", "/v1/audit/events",
            {"Authorization": f"Bearer {self.creator}"}, b"",
        )
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(payload)["error"]["code"], "authorization_unavailable")
        self.assertEqual(self.repository.list_events(1450173940, 0, 10), [])

    def test_malformed_authorization_result_fails_closed(self):
        class MalformedPolicy:
            def authorize(self, **kwargs):
                return {"allowed": True}

        service = RemoteAuditService(
            repository_id=1450173940,
            identity_verifier=TestIdentityVerifier(),
            repository=self.repository,
            authorization_policy=MalformedPolicy(),
        )
        status, headers, payload = service.handle(
            "GET", "/v1/audit/events",
            {"Authorization": f"Bearer {self.creator}"}, b"",
        )
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(payload)["error"]["code"], "authorization_unavailable")

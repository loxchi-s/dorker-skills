"""Command use-case tests for the remote audit service."""

import json
import threading
from concurrent.futures import ThreadPoolExecutor

from audit_service_test_support import RemoteAuditServiceTestBase, fake_token


class AuditCommandTests(RemoteAuditServiceTestBase):
    def test_plan_commit_replay_and_idempotency_conflict(self):
        plan = self.make_plan()
        status, first = self.create_plan(plan=plan)
        self.assertEqual(status, 200)
        self.assertEqual(first["sequence"], 1)
        self.assertFalse(first["replayed"])

        status, replay = self.create_plan(plan=plan)
        self.assertEqual(status, 200)
        self.assertTrue(replay["replayed"])
        self.assertEqual(first["event_hash"], replay["event_hash"])
        self.assertEqual(len(self.repository.list_events(1450173940, 0, 10)), 1)

        status, conflict = self.create_plan(plan=self.make_plan(size=256))
        self.assertEqual(status, 409)
        self.assertEqual(conflict["error"]["code"], "idempotency_conflict")
        self.assertEqual(len(self.repository.list_events(1450173940, 0, 10)), 1)

    def test_plan_token_mismatch_and_duplicate_json_rejected(self):
        plan = self.make_plan()
        plan["approval_token"] = "b" * 64
        status, error = self.create_plan(plan=plan)
        self.assertEqual(status, 422)
        self.assertEqual(error["error"]["code"], "integrity_violation")

        raw = b'{"idempotency_key":"x","idempotency_key":"y","plan":{}}'
        status, error = self.request("POST", "/v1/audit/plans", token=self.creator, body=raw)
        self.assertEqual(status, 400)
        self.assertEqual(len(self.repository.list_events(1450173940, 0, 10)), 0)

    def test_unverified_identity_fails_closed(self):
        status, error = self.create_plan(token=fake_token(999, "intruder"))
        self.assertEqual(status, 401)
        self.assertEqual(error["error"]["code"], "unauthenticated")
        self.assertEqual(self.repository.list_events(1450173940, 0, 10), [])

    def test_creator_cannot_approve_and_decision_is_terminal(self):
        status, created = self.create_plan()
        self.assertEqual(status, 200)
        plan = self.make_plan()
        status, denied = self.request(
            "POST", "/v1/audit/decisions", token=self.creator,
            body={"idempotency_key": "creator-decision", "approval_token": plan["approval_token"], "decision": "approve"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(denied["error"]["code"], "forbidden")

        status, approved = self.request(
            "POST", "/v1/audit/decisions", token=self.approver_a,
            body={"idempotency_key": "approver-decision", "approval_token": plan["approval_token"], "decision": "approve"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(approved["sequence"], 2)

        status, conflict = self.request(
            "POST", "/v1/audit/decisions", token=self.approver_b,
            body={"idempotency_key": "second-decision", "approval_token": plan["approval_token"], "decision": "reject"},
        )
        self.assertEqual(status, 409)
        self.assertEqual(conflict["error"]["code"], "decision_conflict")
        self.assertTrue(self.repository.verify(1450173940))

    def test_approval_evidence_is_audited_and_replay_is_rejected(self):
        self.create_plan()
        first_plan = self.make_plan()
        status, first = self.request(
            "POST", "/v1/audit/decisions", token=self.approver_a,
            body={"idempotency_key": "evidence-one", "approval_token": first_plan["approval_token"], "decision": "approve"},
        )
        self.assertEqual(status, 200)
        event = self.repository.list_events(1450173940, 0, 10)[-1]
        self.assertEqual(event["details"]["approval_evidence"]["issuer"], "test-issuer")
        self.assertIn("evidence_digest", event["details"]["approval_evidence"])
        self.assertEqual(event["details"]["authorization"]["policy_version"], "test-only-v1")
        self.assertNotIn("proof", json.dumps(event["details"]))

        second_plan = self.make_plan(digest="b" * 64)
        self.create_plan(key="plan-two", plan=second_plan)
        status, error = self.request(
            "POST", "/v1/audit/decisions", token=self.approver_a,
            body={"idempotency_key": "evidence-replay", "approval_token": second_plan["approval_token"], "decision": "approve"},
        )
        self.assertEqual(status, 409)
        self.assertEqual(error["error"]["code"], "approval_evidence_replayed")
        self.assertEqual(len(self.repository.list_events(1450173940, 0, 10)), 3)

    def test_concurrent_decisions_commit_exactly_one(self):
        _, _ = self.create_plan()
        plan = self.make_plan()
        barrier = threading.Barrier(2)

        def decide(token, key, decision):
            barrier.wait()
            return self.request(
                "POST", "/v1/audit/decisions", token=token,
                body={"idempotency_key": key, "approval_token": plan["approval_token"], "decision": decision},
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [
                pool.submit(decide, self.approver_a, "race-a", "approve"),
                pool.submit(decide, self.approver_b, "race-b", "reject"),
            ]
            results = [future.result(timeout=5) for future in futures]
        self.assertEqual(sorted(status for status, _ in results), [200, 409])
        events = self.repository.list_events(1450173940, 0, 10)
        self.assertEqual(len(events), 2)
        self.assertTrue(self.repository.verify(1450173940))

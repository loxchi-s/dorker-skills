"""SQLite persistence, idempotency, and integrity tests."""

import json
import sqlite3
import tempfile
from pathlib import Path

from dorker_agent.remote_audit_service import SQLiteAuditRepository, RemoteAuditService
from audit_service_test_support import (
    RemoteAuditServiceTestBase,
    TestIdentityVerifier,
    TestApprovalEvidenceVerifier,
    TestAllowAuthorizationPolicy,
)


class SQLiteAuditRepositoryTests(RemoteAuditServiceTestBase):
    def test_sqlite_repository_survives_reopen_and_consumes_evidence_atomically(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "remote-audit.sqlite3"
            first_repo = SQLiteAuditRepository(database)
            first_service = RemoteAuditService(
                repository_id=1450173940, identity_verifier=TestIdentityVerifier(),
                repository=first_repo, authorization_policy=TestAllowAuthorizationPolicy(),
                approval_evidence_verifier=TestApprovalEvidenceVerifier(),
            )
            plan = self.make_plan()
            status, _, payload = first_service.handle(
                "POST", "/v1/audit/plans", {"Authorization": f"Bearer {self.creator}"},
                json.dumps({"idempotency_key": "durable-plan", "plan": plan}).encode(),
            )
            self.assertEqual(status, 200)
            created = json.loads(payload)
            replay_status, _, replay_payload = first_service.handle(
                "POST", "/v1/audit/plans", {"Authorization": f"Bearer {self.creator}"},
                json.dumps({"idempotency_key": "durable-plan", "plan": plan}).encode(),
            )
            self.assertEqual(replay_status, 200)
            self.assertTrue(json.loads(replay_payload)["replayed"])
            changed_plan = self.make_plan(size=256, digest="c" * 64)
            conflict_status, _, conflict_payload = first_service.handle(
                "POST", "/v1/audit/plans", {"Authorization": f"Bearer {self.creator}"},
                json.dumps({"idempotency_key": "durable-plan", "plan": changed_plan}).encode(),
            )
            self.assertEqual(conflict_status, 409)
            self.assertEqual(json.loads(conflict_payload)["error"]["code"], "idempotency_conflict")

            second_repo = SQLiteAuditRepository(database)
            second_service = RemoteAuditService(
                repository_id=1450173940, identity_verifier=TestIdentityVerifier(),
                repository=second_repo, authorization_policy=TestAllowAuthorizationPolicy(),
                approval_evidence_verifier=TestApprovalEvidenceVerifier(),
            )
            status, _, payload = second_service.handle(
                "GET", "/v1/audit/events?limit=10", {"Authorization": f"Bearer {self.creator}"}, b"",
            )
            self.assertEqual(status, 200)
            self.assertEqual(len(json.loads(payload)["events"]), 1)

            decision_body = {
                "idempotency_key": "durable-decision", "approval_token": plan["approval_token"],
                "decision": "approve", "evidence": {"proof": "test-only"},
            }
            status, _, payload = second_service.handle(
                "POST", "/v1/audit/decisions", {"Authorization": f"Bearer {self.approver_a}"},
                json.dumps(decision_body).encode(),
            )
            self.assertEqual(status, 200)
            decision = json.loads(payload)
            self.assertEqual(decision["sequence"], 2)

            reopened = SQLiteAuditRepository(database)
            self.assertTrue(reopened.verify(1450173940))
            self.assertEqual(len(reopened.list_events(1450173940, 0, 10)), 2)
            self.assertEqual(reopened.lookup(1450173940, "durable-plan")["event_hash"], created["event_hash"])

            second_plan = self.make_plan(digest="b" * 64)
            status, _, payload = first_service.handle(
                "POST", "/v1/audit/plans", {"Authorization": f"Bearer {self.creator}"},
                json.dumps({"idempotency_key": "durable-plan-two", "plan": second_plan}).encode(),
            )
            self.assertEqual(status, 200)
            replay_body = {
                "idempotency_key": "durable-evidence-replay",
                "approval_token": second_plan["approval_token"],
                "decision": "approve", "evidence": {"proof": "test-only"},
            }
            status, _, payload = first_service.handle(
                "POST", "/v1/audit/decisions", {"Authorization": f"Bearer {self.approver_a}"},
                json.dumps(replay_body).encode(),
            )
            self.assertEqual(status, 409)
            self.assertEqual(json.loads(payload)["error"]["code"], "approval_evidence_replayed")

    def test_sqlite_capacity_failure_rolls_back_without_consuming_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "capacity.sqlite3"
            limited = SQLiteAuditRepository(database, max_events=1)
            service = RemoteAuditService(
                repository_id=1450173940, identity_verifier=TestIdentityVerifier(),
                repository=limited, authorization_policy=TestAllowAuthorizationPolicy(),
                approval_evidence_verifier=TestApprovalEvidenceVerifier(),
            )
            plan = self.make_plan()
            status, _, _ = service.handle(
                "POST", "/v1/audit/plans", {"Authorization": f"Bearer {self.creator}"},
                json.dumps({"idempotency_key": "capacity-plan", "plan": plan}).encode(),
            )
            self.assertEqual(status, 200)
            decision = {
                "idempotency_key": "capacity-decision", "approval_token": plan["approval_token"],
                "decision": "approve", "evidence": {"proof": "test-only"},
            }
            status, _, payload = service.handle(
                "POST", "/v1/audit/decisions", {"Authorization": f"Bearer {self.approver_a}"},
                json.dumps(decision).encode(),
            )
            self.assertEqual(status, 503)
            self.assertEqual(json.loads(payload)["error"]["code"], "unavailable")
            self.assertEqual(len(limited.list_events(1450173940, 0, 10)), 1)

            recovered = SQLiteAuditRepository(database, max_events=10)
            recovered_service = RemoteAuditService(
                repository_id=1450173940, identity_verifier=TestIdentityVerifier(),
                repository=recovered, authorization_policy=TestAllowAuthorizationPolicy(),
                approval_evidence_verifier=TestApprovalEvidenceVerifier(),
            )
            status, _, payload = recovered_service.handle(
                "POST", "/v1/audit/decisions", {"Authorization": f"Bearer {self.approver_a}"},
                json.dumps(decision).encode(),
            )
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(payload)["sequence"], 2)

    def test_sqlite_head_mismatch_blocks_reads_and_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "head.sqlite3"
            repository = SQLiteAuditRepository(database)
            service = RemoteAuditService(
                repository_id=1450173940, identity_verifier=TestIdentityVerifier(),
                repository=repository, authorization_policy=TestAllowAuthorizationPolicy(),
                approval_evidence_verifier=TestApprovalEvidenceVerifier(),
            )
            plan = self.make_plan()
            status, _, _ = service.handle(
                "POST", "/v1/audit/plans", {"Authorization": f"Bearer {self.creator}"},
                json.dumps({"idempotency_key": "head-plan", "plan": plan}).encode(),
            )
            self.assertEqual(status, 200)
            db = sqlite3.connect(database)
            try:
                db.execute(
                    "UPDATE remote_audit_heads SET event_hash=? WHERE repository_id=?",
                    ("f" * 64, 1450173940),
                )
                db.commit()
            finally:
                db.close()
            self.assertFalse(repository.verify(1450173940))
            status, _, payload = service.handle(
                "GET", "/v1/audit/events?limit=10", {"Authorization": f"Bearer {self.creator}"}, b"",
            )
            self.assertEqual(status, 422)
            self.assertEqual(json.loads(payload)["error"]["code"], "integrity_violation")

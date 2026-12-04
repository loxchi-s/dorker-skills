"""SQLite cross-instance concurrency tests."""

import json
import sqlite3
import tempfile
import threading
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

from dorker_agent.remote_audit_service import SQLiteAuditRepository, RemoteAuditService
from audit_service_test_support import (
    RemoteAuditServiceTestBase,
    TestIdentityVerifier,
    TestApprovalEvidenceVerifier,
    TestAllowAuthorizationPolicy,
)


class SQLiteAuditConcurrencyTests(RemoteAuditServiceTestBase):
    def test_sqlite_repository_serializes_concurrent_terminal_decisions(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "race.sqlite3"
            repositories = [SQLiteAuditRepository(database) for _ in range(2)]
            services = [
                RemoteAuditService(
                    repository_id=1450173940, identity_verifier=TestIdentityVerifier(),
                    repository=repository, authorization_policy=TestAllowAuthorizationPolicy(),
                    approval_evidence_verifier=TestApprovalEvidenceVerifier(),
                )
                for repository in repositories
            ]
            plan = self.make_plan()
            status, _, _ = services[0].handle(
                "POST", "/v1/audit/plans", {"Authorization": f"Bearer {self.creator}"},
                json.dumps({"idempotency_key": "race-plan", "plan": plan}).encode(),
            )
            self.assertEqual(status, 200)
            barrier = threading.Barrier(2)

            def decide(index, actor, decision):
                barrier.wait()
                body = {
                    "idempotency_key": f"race-{index}", "approval_token": plan["approval_token"],
                    "decision": decision, "evidence": {"proof": "test-only"},
                }
                status, _, payload = services[index].handle(
                    "POST", "/v1/audit/decisions", {"Authorization": f"Bearer {actor}"},
                    json.dumps(body).encode(),
                )
                return status, json.loads(payload)

            with ThreadPoolExecutor(max_workers=2) as pool:
                results = [
                    pool.submit(decide, 0, self.approver_a, "approve"),
                    pool.submit(decide, 1, self.approver_b, "reject"),
                ]
                outcomes = [future.result(timeout=10) for future in results]
            self.assertEqual(sorted(status for status, _ in outcomes), [200, 409])
            final_repo = SQLiteAuditRepository(database)
            self.assertTrue(final_repo.verify(1450173940))
            self.assertEqual(len(final_repo.list_events(1450173940, 0, 10)), 2)

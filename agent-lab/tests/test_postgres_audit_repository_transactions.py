from __future__ import annotations

import hashlib
import os
from postgres_audit_test_support import VerifiedGitHubActor

from postgres_audit_test_support import (
    AuditServiceError,
    PostgresAuditRepository,
    PostgresAuditRepositoryTestCase,
)


class TestPostgresAuditRepositoryTransactions(PostgresAuditRepositoryTestCase):
    def test_failed_late_write_rolls_back_event_and_head(self):
        admin_dsn = os.environ.get("DORKER_TEST_POSTGRES_ADMIN_DSN")
        if not admin_dsn:
            self.skipTest("DORKER_TEST_POSTGRES_ADMIN_DSN is not configured")

        import psycopg

        repository_id = self.repository_id + 2
        admin = psycopg.connect(admin_dsn)
        try:
            with admin.cursor() as cursor:
                cursor.execute("""
                    CREATE OR REPLACE FUNCTION remote_audit.test_reject_plan_insert()
                    RETURNS trigger LANGUAGE plpgsql AS $function$
                    BEGIN
                        RAISE EXCEPTION 'forced rollback integration test'
                            USING ERRCODE = 'P0001';
                    END;
                    $function$
                """)
                cursor.execute("""
                    CREATE TRIGGER test_reject_plan_insert
                    BEFORE INSERT ON remote_audit.plans
                    FOR EACH ROW EXECUTE FUNCTION remote_audit.test_reject_plan_insert()
                """)
            admin.commit()

            key = "rollback-late-write"
            token = hashlib.sha256(key.encode()).hexdigest()
            with self.assertRaises(AuditServiceError) as failure:
                self.repository.append(
                    repository_id=repository_id,
                    idempotency_key=key,
                    request_hash=hashlib.sha256(key.encode()).hexdigest(),
                    event_type="gc_plan_created",
                    actor=self.actor,
                    details={"plan": {"approval_token": token, "fixture": key}},
                    approval_token=token,
                )
            self.assertEqual(failure.exception.code, "repository_unavailable")

            with admin.cursor() as cursor:
                cursor.execute(
                    "SELECT "
                    "(SELECT COUNT(*) FROM remote_audit.events WHERE repository_id = %s), "
                    "(SELECT COUNT(*) FROM remote_audit.heads WHERE repository_id = %s), "
                    "(SELECT COUNT(*) FROM remote_audit.plans WHERE repository_id = %s)",
                    (repository_id, repository_id, repository_id),
                )
                self.assertEqual(cursor.fetchone(), (0, 0, 0))
        finally:
            with admin.cursor() as cursor:
                cursor.execute(
                    "DROP TRIGGER IF EXISTS test_reject_plan_insert ON remote_audit.plans"
                )
                cursor.execute(
                    "DROP FUNCTION IF EXISTS remote_audit.test_reject_plan_insert()"
                )
            admin.commit()
            admin.close()

    def test_failed_evidence_index_write_rolls_back_decision_event_and_head(self):
        admin_dsn = os.environ.get("DORKER_TEST_POSTGRES_ADMIN_DSN")
        if not admin_dsn:
            self.skipTest("DORKER_TEST_POSTGRES_ADMIN_DSN is not configured")
        import psycopg

        repository_id = self.repository_id + 22
        token = hashlib.sha256(b"decision-write-rollback").hexdigest()
        self.append_plan("decision-write-rollback-plan", token, repository_id=repository_id)
        admin = psycopg.connect(admin_dsn)
        try:
            with admin.cursor() as cursor:
                cursor.execute("""
                    CREATE OR REPLACE FUNCTION remote_audit.test_reject_evidence_insert()
                    RETURNS trigger LANGUAGE plpgsql AS $function$
                    BEGIN
                        RAISE EXCEPTION 'forced evidence-index rollback test'
                            USING ERRCODE = 'P0001';
                    END;
                    $function$
                """)
                cursor.execute("""
                    CREATE TRIGGER test_reject_evidence_insert
                    BEFORE INSERT ON remote_audit.consumed_evidence
                    FOR EACH ROW EXECUTE FUNCTION remote_audit.test_reject_evidence_insert()
                """)
            admin.commit()
            reviewer = VerifiedGitHubActor(910006, "reviewer-rollback")
            with self.assertRaises(AuditServiceError) as failure:
                self.append_decision(
                    repository_id=repository_id, token=token, key="decision-rollback",
                    actor=reviewer, evidence_id="rollback-evidence",
                )
            self.assertEqual(failure.exception.code, "repository_unavailable")
            with admin.cursor() as cursor:
                cursor.execute(
                    "SELECT "
                    "(SELECT COUNT(*) FROM remote_audit.events WHERE repository_id = %s), "
                    "(SELECT COUNT(*) FROM remote_audit.heads WHERE repository_id = %s), "
                    "(SELECT COUNT(*) FROM remote_audit.decisions WHERE repository_id = %s), "
                    "(SELECT COUNT(*) FROM remote_audit.consumed_evidence WHERE repository_id = %s)",
                    (repository_id, repository_id, repository_id, repository_id),
                )
                # The plan event/head remain; the failed decision adds no partial rows.
                self.assertEqual(cursor.fetchone(), (1, 1, 0, 0))
        finally:
            with admin.cursor() as cursor:
                cursor.execute("DROP TRIGGER IF EXISTS test_reject_evidence_insert ON remote_audit.consumed_evidence")
                cursor.execute("DROP FUNCTION IF EXISTS remote_audit.test_reject_evidence_insert()")
            admin.commit()
            admin.close()

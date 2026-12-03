from __future__ import annotations

import hashlib
import os

from postgres_audit_test_support import (
    AuditServiceError,
    PostgresAuditRepository,
    PostgresAuditRepositoryTestCase,
)


class TestPostgresAuditRepositoryIntegrity(PostgresAuditRepositoryTestCase):
    def test_hash_chain_detects_direct_payload_tampering(self):
        admin_dsn = os.environ.get("DORKER_TEST_POSTGRES_ADMIN_DSN")
        if not admin_dsn:
            self.skipTest("DORKER_TEST_POSTGRES_ADMIN_DSN is not configured")

        import psycopg

        repository_id = self.repository_id + 5
        key = "tamper-detection"
        token = hashlib.sha256((key + "-plan").encode()).hexdigest()
        event, replayed = self.repository.append(
            repository_id=repository_id,
            idempotency_key=key,
            request_hash=hashlib.sha256((key + "-request").encode()).hexdigest(),
            event_type="gc_plan_created",
            actor=self.actor,
            details={"plan": {"approval_token": token, "fixture": key}},
            approval_token=token,
        )
        self.assertFalse(replayed)

        with psycopg.connect(admin_dsn) as admin:
            with admin.cursor() as cursor:
                cursor.execute(
                    "UPDATE remote_audit.events "
                    "SET event_document = jsonb_set(event_document, "
                    "'{details,plan,fixture}', %s::jsonb) "
                    "WHERE repository_id = %s AND sequence = %s",
                    ('"tampered"', repository_id, event["sequence"]),
                )

        self.assertFalse(self.repository.verify(repository_id))
        with self.assertRaises(AuditServiceError) as failure:
            self.repository.lookup(repository_id, key)
        self.assertEqual(failure.exception.code, "integrity_violation")

    def test_hash_chain_verification_detects_plan_index_tampering(self):
        admin_dsn = os.environ.get("DORKER_TEST_POSTGRES_ADMIN_DSN")
        if not admin_dsn:
            self.skipTest("DORKER_TEST_POSTGRES_ADMIN_DSN is not configured")

        import psycopg

        repository_id = self.repository_id + 6
        key = "tampered-plan-index"
        token = hashlib.sha256((key + "-plan").encode()).hexdigest()
        event, replayed = self.repository.append(
            repository_id=repository_id,
            idempotency_key=key,
            request_hash=hashlib.sha256(key.encode()).hexdigest(),
            event_type="gc_plan_created",
            actor=self.actor,
            details={"plan": {"approval_token": token, "fixture": key}},
            approval_token=token,
        )
        self.assertFalse(replayed)

        with psycopg.connect(admin_dsn) as admin:
            with admin.cursor() as cursor:
                cursor.execute(
                    "UPDATE remote_audit.plans SET creator_actor_id = creator_actor_id + 1 "
                    "WHERE repository_id = %s AND plan_token = %s",
                    (repository_id, token),
                )
                # The index row is changed without touching the event hash.
                self.assertEqual(cursor.rowcount, 1)

        self.assertFalse(self.repository.verify(repository_id))
        with self.assertRaises(AuditServiceError) as failure:
            self.repository.lookup(repository_id, key)
        self.assertEqual(failure.exception.code, "integrity_violation")

from __future__ import annotations

import hashlib
import os

from postgres_audit_test_support import (
    AuditServiceError,
    PostgresAuditRepository,
    PostgresAuditRepositoryTestCase,
)


class TestPostgresAuditRepository(PostgresAuditRepositoryTestCase):
    def test_role_membership_inherits_least_privilege_and_rls(self):
        if not self.test_role:
            self.skipTest("DORKER_TEST_POSTGRES_ROLE is not configured")
        conn = self.repository._connect()
        try:
            with conn.cursor() as cursor:
                cursor.execute(
                    "SELECT current_user, "
                    "(SELECT rolcanlogin AND rolinherit AND NOT rolsuper AND NOT rolcreatedb "
                    "AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls FROM pg_roles "
                    "WHERE rolname = current_user) AS login_role_restricted, "
                    "NOT EXISTS (SELECT 1 FROM pg_class c "
                    "JOIN pg_namespace n ON n.oid = c.relnamespace "
                    "JOIN pg_roles owner_role ON owner_role.oid = c.relowner "
                    "WHERE n.nspname = 'remote_audit' AND owner_role.rolname = current_user) "
                    "AS not_table_owner, "
                    "pg_has_role(current_user, 'remote_audit_app', 'MEMBER') AS is_member, "
                    "(SELECT COUNT(*) = 1 FROM pg_auth_members m "
                    "JOIN pg_roles granted_role ON granted_role.oid = m.roleid "
                    "JOIN pg_roles member_role ON member_role.oid = m.member "
                    "WHERE member_role.rolname = current_user "
                    "AND granted_role.rolname = 'remote_audit_app') AS only_expected_membership, "
                    "NOT EXISTS (SELECT 1 FROM pg_auth_members m "
                    "WHERE m.member = (SELECT oid FROM pg_roles WHERE rolname = 'remote_audit_app')) "
                    "AS app_role_has_no_parent_roles, "
                    "has_table_privilege(current_user, 'remote_audit.events', 'SELECT') AS can_select, "
                    "has_table_privilege(current_user, 'remote_audit.events', 'INSERT') AS can_insert, "
                    "has_table_privilege(current_user, 'remote_audit.events', 'UPDATE') AS can_update_events, "
                    "has_table_privilege(current_user, 'remote_audit.events', 'DELETE') AS can_delete, "
                    "has_table_privilege(current_user, 'remote_audit.events', 'TRUNCATE') AS can_truncate, "
                    "has_table_privilege(current_user, 'remote_audit.heads', 'UPDATE') AS can_update_head, "
                    "has_schema_privilege(current_user, 'remote_audit', 'CREATE') AS can_create_in_schema, "
                    "(SELECT NOT rolinherit AND NOT rolcanlogin AND NOT rolsuper "
                    "AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication "
                    "AND NOT rolbypassrls FROM pg_roles "
                    "WHERE rolname = 'remote_audit_app') AS app_role_restricted, "
                    "NOT has_schema_privilege('anon', 'remote_audit', 'USAGE') AS anon_schema_denied, "
                    "NOT has_schema_privilege('authenticated', 'remote_audit', 'USAGE') AS authenticated_schema_denied, "
                    "NOT has_table_privilege('anon', 'remote_audit.events', 'SELECT') AS anon_select_denied, "
                    "NOT has_table_privilege('authenticated', 'remote_audit.events', 'SELECT') AS authenticated_select_denied"
                )
                privileges = cursor.fetchone()
                self.assertEqual(privileges["current_user"], "remote_audit_login")
                self.assertTrue(privileges["login_role_restricted"])
                self.assertTrue(privileges["not_table_owner"])
                self.assertTrue(privileges["is_member"])
                self.assertTrue(privileges["only_expected_membership"])
                self.assertTrue(privileges["app_role_has_no_parent_roles"])
                self.assertTrue(privileges["can_select"])
                self.assertTrue(privileges["can_insert"])
                self.assertFalse(privileges["can_update_events"])
                self.assertFalse(privileges["can_delete"])
                self.assertFalse(privileges["can_truncate"])
                self.assertTrue(privileges["can_update_head"])
                self.assertFalse(privileges["can_create_in_schema"])
                self.assertTrue(privileges["app_role_restricted"])
                self.assertTrue(privileges["anon_schema_denied"])
                self.assertTrue(privileges["authenticated_schema_denied"])
                self.assertTrue(privileges["anon_select_denied"])
                self.assertTrue(privileges["authenticated_select_denied"])
                cursor.execute(
                    "SELECT bool_and(c.relrowsecurity) AS all_rls_enabled, "
                    "bool_and(row_security_active(c.oid)) AS rls_active_for_login "
                    "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE n.nspname = 'remote_audit' AND c.relkind = 'r'"
                )
                rls = cursor.fetchone()
                self.assertTrue(rls["all_rls_enabled"])
                self.assertTrue(rls["rls_active_for_login"])
        finally:
            conn.rollback()
            conn.close()

    def test_bounded_readiness_matches_persisted_head(self):
        readiness_repository_id = int.from_bytes(os.urandom(8), "big") % (2**63 - 1) + 1
        self.assertTrue(self.repository.readiness(readiness_repository_id))
        token = hashlib.sha256(b"readiness-plan").hexdigest()
        self.append_plan("readiness-key", token, repository_id=readiness_repository_id)
        self.assertTrue(self.repository.readiness(readiness_repository_id))
        self.assertTrue(self.repository.verify(readiness_repository_id))

    def test_database_budget_blocks_new_writes_but_allows_idempotent_replay(self):
        repository_id = int.from_bytes(os.urandom(8), "big") % (2**63 - 1) + 1
        key = "budget-replay"
        token = hashlib.sha256(b"budget-replay-plan").hexdigest()
        request_hash = hashlib.sha256(key.encode()).hexdigest()
        self.append_plan(key, token, repository_id=repository_id)
        limited = PostgresAuditRepository(self.repository._connect, max_database_bytes=1)

        replay, was_replayed = limited.append(
            repository_id=repository_id, idempotency_key=key,
            request_hash=request_hash, event_type="gc_plan_created",
            actor=self.actor, details={"plan": {"fixture": key}},
            approval_token=token,
        )
        self.assertTrue(was_replayed)
        self.assertEqual(replay["sequence"], 1)

        with self.assertRaises(AuditServiceError) as blocked:
            limited.append(
                repository_id=repository_id, idempotency_key="budget-blocked",
                request_hash=hashlib.sha256(b"budget-blocked").hexdigest(),
                event_type="gc_plan_created", actor=self.actor,
                details={"plan": {"fixture": "budget-blocked"}},
                approval_token=hashlib.sha256(b"budget-blocked-plan").hexdigest(),
            )
        self.assertEqual(blocked.exception.code, "database_budget_reached")

    def test_idempotency_integrity_and_cross_connection_reads(self):
        token = hashlib.sha256(b"one-plan").hexdigest()
        first, replayed = self.append_plan("one-key", token)
        self.assertFalse(replayed)
        replay, was_replayed = self.append_plan("one-key", token)
        self.assertTrue(was_replayed)
        self.assertEqual(first, replay)
        self.assertEqual(self.repository.lookup(self.repository_id, "one-key"), first)
        self.assertEqual(self.repository.list_events(self.repository_id, 0, 10), [first])
        self.assertTrue(self.repository.verify(self.repository_id))

        with self.assertRaises(AuditServiceError) as conflict:
            self.repository.append(
                repository_id=self.repository_id,
                idempotency_key="one-key",
                request_hash=hashlib.sha256(b"different-request").hexdigest(),
                event_type="gc_plan_created",
                actor=self.actor,
                details={"plan": {"fixture": "different"}},
                approval_token=hashlib.sha256(b"different-plan").hexdigest(),
            )
        self.assertEqual(conflict.exception.code, "idempotency_conflict")

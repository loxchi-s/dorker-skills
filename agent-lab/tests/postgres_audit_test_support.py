"""Shared PostgreSQL integration-test fixture and repository helpers."""

from __future__ import annotations

import hashlib
import os
import unittest

from dorker_agent.artifacts import VerifiedGitHubActor
from dorker_agent.audit_service.errors import AdapterError
from dorker_agent.audit_service.models import AuthorizationResult, VerifiedApprovalEvidence
from dorker_agent.postgres_audit_repository import PostgresAuditRepository

__all__ = [
    "AdapterError",
    "PostgresAuditRepository",
    "PostgresAuditRepositoryTestCase",
    "VerifiedGitHubActor",
]

_DSN = os.environ.get("DORKER_TEST_POSTGRES_DSN")


@unittest.skipUnless(_DSN, "DORKER_TEST_POSTGRES_DSN is not configured")
class PostgresAuditRepositoryTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            import psycopg  # noqa: F401
        except ImportError as exc:
            raise unittest.SkipTest("psycopg is not installed") from exc
        cls.test_role = os.environ.get("DORKER_TEST_POSTGRES_ROLE")
        role = cls.test_role
        if role:
            if not role.replace("_", "").isalnum():
                raise ValueError("invalid test database role")
            import psycopg
            from psycopg.rows import dict_row
            cls.repository = PostgresAuditRepository(
                lambda: psycopg.connect(
                    _DSN, row_factory=dict_row, connect_timeout=5,
                    application_name="dorker-remote-audit-test",
                )
            )
        else:
            cls.repository = PostgresAuditRepository.from_dsn(_DSN)
        cls.repository_id = int.from_bytes(os.urandom(8), "big") % (2**63 - 1) + 1
        cls.actor = VerifiedGitHubActor(910001, "postgres-adapter-test")

    def append_plan(self, key: str, token: str, *, repository_id: int | None = None):
        return self.repository.append(
            repository_id=repository_id or self.repository_id,
            idempotency_key=key,
            request_hash=hashlib.sha256(key.encode()).hexdigest(),
            event_type="gc_plan_created",
            actor=self.actor,
            details={"plan": {"approval_token": token, "fixture": key}},
            approval_token=token,
        )

    def append_decision(self, *, repository_id: int, token: str, key: str, actor: VerifiedGitHubActor, evidence_id: str, decision: str = "approve"):
        evidence = VerifiedApprovalEvidence(
            issuer="test-issuer", evidence_id=evidence_id, repository_id=repository_id,
            plan_token=token, decision=decision, reviewer_actor_id=actor.github_id,
            evidence_digest=hashlib.sha256(f"{token}:{evidence_id}".encode()).hexdigest(),
        )
        authorization = AuthorizationResult(
            allowed=True, decision_id=f"decision-{key}", policy_version="integration-test-v1",
        )
        return self.repository.append(
            repository_id=repository_id, idempotency_key=key,
            request_hash=hashlib.sha256(key.encode()).hexdigest(),
            event_type="gc_plan_approved" if decision == "approve" else "gc_plan_rejected",
            actor=actor, details={"approval_token": token, "decision": decision},
            approval_token=token, approval_evidence=evidence, authorization=authorization,
        )

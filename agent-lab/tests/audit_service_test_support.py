"""Shared fixtures for remote audit service tests."""

from __future__ import annotations

import base64
import hashlib
import json
import unittest

from dorker_agent.artifacts import VerifiedGitHubActor
from dorker_agent.remote_audit_service import (
    AuthorizationResult,
    InMemoryAuditRepository,
    RemoteAuditService,
    VerifiedApprovalEvidence,
)


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def fake_token(actor_id: int, login: str) -> str:
    header = b64url(b'{"alg":"RS256","kid":"fake"}')
    payload = b64url(json.dumps({"actor_id": actor_id, "actor": login}).encode())
    return f"{header}.{payload}.test-signature"


class TestIdentityVerifier:
    def __init__(self):
        self.allowed = {
            fake_token(101, "creator"): VerifiedGitHubActor(101, "creator"),
            fake_token(202, "approver-a"): VerifiedGitHubActor(202, "approver-a"),
            fake_token(303, "approver-b"): VerifiedGitHubActor(303, "approver-b"),
        }

    def verify(self, claim):
        actor = self.allowed.get(claim.oidc_token)
        if actor is None or (claim.github_id, claim.login) != (actor.github_id, actor.login):
            from dorker_agent.github_oidc import OIDCVerificationError
            raise OIDCVerificationError("fake identity not allowed")
        return actor


class TestApprovalEvidenceVerifier:
    def verify(self, *, envelope, repository_id, plan_token, decision, actor):
        if envelope != {"proof": "test-only"}:
            raise ValueError("invalid test evidence")
        return VerifiedApprovalEvidence(
            issuer="test-issuer", evidence_id=f"review-{actor.github_id}-{decision}",
            repository_id=repository_id, plan_token=plan_token, decision=decision,
            reviewer_actor_id=actor.github_id,
            evidence_digest=hashlib.sha256(
                f"{plan_token}:{decision}:{actor.github_id}".encode()
            ).hexdigest(),
        )


class TestAllowAuthorizationPolicy:
    def authorize(self, *, actor, operation, repository_id, plan_token):
        return AuthorizationResult(
            allowed=True,
            decision_id="test-allow",
            policy_version="test-only-v1",
        )


class RemoteAuditServiceTestBase(unittest.TestCase):
    def setUp(self):
        self.repository = InMemoryAuditRepository()
        self.service = RemoteAuditService(
            repository_id=1450173940,
            identity_verifier=TestIdentityVerifier(),
            repository=self.repository,
            authorization_policy=TestAllowAuthorizationPolicy(),
            approval_evidence_verifier=TestApprovalEvidenceVerifier(),
        )
        self.creator = fake_token(101, "creator")
        self.approver_a = fake_token(202, "approver-a")
        self.approver_b = fake_token(303, "approver-b")

    def request(self, method, path, *, token=None, body=None):
        headers = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if method == "POST" and path == "/v1/audit/decisions" and isinstance(body, dict):
            body = {**body, "evidence": {"proof": "test-only"}}
        raw = body if isinstance(body, bytes) else json.dumps(body).encode() if body is not None else b""
        status, response_headers, payload = self.service.handle(method, path, headers, raw)
        return status, json.loads(payload)

    @staticmethod
    def make_plan(*, size=128, digest="a" * 64):
        cutoff = 1_800_000_000_000_000_000
        candidates = [{
            "sha256": digest,
            "size_bytes": size,
            "mtime_unix_ns": cutoff - 1,
        }]
        canonical = json.dumps(
            {"cutoff_unix_ns": cutoff, "candidates": candidates},
            sort_keys=True, separators=(",", ":"),
        ).encode()
        return {
            "approval_token": hashlib.sha256(canonical).hexdigest(),
            "cutoff_unix_ns": cutoff,
            "total_bytes": size,
            "candidates": candidates,
        }

    def create_plan(self, *, key="plan-key", token=None, plan=None):
        return self.request(
            "POST", "/v1/audit/plans", token=token or self.creator,
            body={"idempotency_key": key, "plan": plan or self.make_plan()},
        )

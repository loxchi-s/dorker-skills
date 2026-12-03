from __future__ import annotations

import base64
import ast
import hashlib
import json
import sqlite3
import threading
import tempfile
import time
from pathlib import Path
import unittest
from concurrent.futures import ThreadPoolExecutor

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from dorker_agent.audit_service.application import RemoteAuditApplicationService
from dorker_agent.audit_service.contracts import (
    CheckAuditHealthQuery, CreatePlanCommand, ListAuditEventsQuery,
)
from dorker_agent.artifacts import VerifiedGitHubActor
from dorker_agent.github_oidc import GitHubActionsOIDCVerifier, GitHubOIDCPolicy
from dorker_agent.remote_audit import RemoteAuditHttpClient
from dorker_agent.audit_service.adapters.wsgi import RemoteAuditWSGIAdapter
from dorker_agent.remote_audit_service import (
    AuthorizationResult,
    VerifiedApprovalEvidence,
    InMemoryAuditRepository,
    SQLiteAuditRepository,
    RemoteAuditService,
    RequestRateLimiter,
    SQLiteRequestRateLimiter,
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
            evidence_digest=hashlib.sha256(f"{plan_token}:{decision}:{actor.github_id}".encode()).hexdigest(),
        )


class TestAllowAuthorizationPolicy:
    def authorize(self, *, actor, operation, repository_id, plan_token):
        return AuthorizationResult(
            allowed=True,
            decision_id="test-allow",
            policy_version="test-only-v1",
        )


class RemoteAuditServiceTests(unittest.TestCase):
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

    def test_health_reports_test_only_and_chain_readiness(self):
        status, health = self.request("GET", "/v1/audit/health", token=self.creator)
        self.assertEqual(status, 200)
        self.assertTrue(health["ready"])
        self.assertEqual(health["mode"], "in-memory-test-only")



    def test_health_endpoint_requires_authenticated_workflow_identity(self):
        status, error = self.request("GET", "/v1/audit/health")
        self.assertEqual(status, 401)
        self.assertEqual(error["error"]["code"], "unauthenticated")

    def test_corrupted_chain_blocks_reads_and_writes(self):
        self.assertEqual(self.create_plan()[0], 200)
        self.repository._events[1450173940][0]["details"]["tampered"] = True
        status, error = self.request(
            "GET", "/v1/audit/events?limit=10", token=self.creator,
        )
        self.assertEqual(status, 422)
        self.assertEqual(error["error"]["code"], "integrity_violation")
        status, error = self.create_plan(key="after-tamper")
        self.assertEqual(status, 422)
        self.assertEqual(error["error"]["code"], "integrity_violation")

    def test_unauthenticated_request_and_oversized_body_rejected(self):
        status, error = self.request("GET", "/v1/audit/events")
        self.assertEqual(status, 401)
        status, headers, payload = self.service.handle(
            "POST", "/v1/audit/plans", {}, b"x" * (64 * 1024 + 1),
        )
        self.assertEqual(status, 413)


    def test_malformed_request_shapes_and_oversized_targets_fail_closed(self):
        cases = [
            ("GET", "/v1/audit/events?limit=1&cursor=MQ&extra=x", {"Authorization": f"Bearer {self.creator}"}, b""),
            ("GET", "/" + "x" * 4096, {"Authorization": f"Bearer {self.creator}"}, b""),
            ("GET", "/v1/audit/events", {"Authorization": 7}, b""),
            ("GET", "/v1/audit/events", {}, "not-bytes"),
        ]
        for method, target, headers, body in cases:
            status, payload_headers, payload = self.service.handle(method, target, headers, body)
            self.assertEqual(status, 400)
            self.assertEqual(json.loads(payload)["error"]["code"], "invalid_request")

    def test_invalid_base64url_bearer_segment_is_rejected_before_verifier(self):
        token = self.creator.split(".")
        token[1] += "!"
        status, error = self.request("GET", "/v1/audit/events", token=".".join(token))
        self.assertEqual(status, 401)
        self.assertEqual(error["error"]["code"], "unauthenticated")
        self.assertEqual(self.repository.list_events(1450173940, 0, 10), [])

    def test_deeply_nested_json_is_rejected_without_worker_exception(self):
        raw = b'{"idempotency_key":"deep","plan":' + b"[" * 2000 + b"0" + b"]" * 2000 + b"}"
        status, headers, payload = self.service.handle(
            "POST", "/v1/audit/plans", {"Authorization": f"Bearer {self.creator}"}, raw,
        )
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(payload)["error"]["code"], "invalid_request")
        self.assertEqual(self.repository.list_events(1450173940, 0, 10), [])

    def test_request_rate_limiter_refills_and_bounds_client_state(self):
        now = [0.0]
        limiter = RequestRateLimiter(
            global_rate_per_minute=1, global_burst=1,
            per_client_rate_per_minute=1, per_client_burst=1,
            max_clients=2, clock=lambda: now[0],
        )
        self.assertEqual(limiter.allow("client-a"), (True, 0))
        allowed, retry_after = limiter.allow("client-a")
        self.assertFalse(allowed)
        self.assertGreaterEqual(retry_after, 1)
        now[0] = 60.0
        self.assertEqual(limiter.allow("client-a"), (True, 0))
        limiter.allow("client-b")
        limiter.allow("client-c")
        self.assertLessEqual(len(limiter._clients), 2)

    def test_sqlite_rate_limiter_shares_global_bucket_across_instances(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "rate-limit.sqlite3"
            first = SQLiteRequestRateLimiter(
                database, global_rate_per_minute=1, global_burst=1,
                per_client_rate_per_minute=60, per_client_burst=10,
            )
            second = SQLiteRequestRateLimiter(
                database, global_rate_per_minute=1, global_burst=1,
                per_client_rate_per_minute=60, per_client_burst=10,
            )
            self.assertEqual(first.allow("client-a"), (True, 0))
            allowed, retry_after = second.allow("client-b")
            self.assertFalse(allowed)
            self.assertGreaterEqual(retry_after, 1)

    def test_sqlite_rate_limiter_serializes_concurrent_workers(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "rate-limit-race.sqlite3"
            limiters = [
                SQLiteRequestRateLimiter(
                    database, global_rate_per_minute=1, global_burst=2,
                    per_client_rate_per_minute=60, per_client_burst=10,
                    busy_timeout_ms=5000,
                )
                for _ in range(8)
            ]
            with ThreadPoolExecutor(max_workers=8) as pool:
                outcomes = list(pool.map(
                    lambda item: item.allow(f"client-{id(item)}"),
                    limiters,
                ))
            self.assertEqual(sum(1 for allowed, _ in outcomes if allowed), 2)
            self.assertEqual(sum(1 for allowed, _ in outcomes if not allowed), 6)

    def test_sqlite_rate_limiter_keeps_current_client_during_lru_eviction(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "rate-limit-eviction.sqlite3"
            limiter = SQLiteRequestRateLimiter(
                database, global_rate_per_minute=600, global_burst=10,
                per_client_rate_per_minute=600, per_client_burst=1,
                max_clients=1, clock=lambda: 100.0,
            )
            self.assertEqual(limiter.allow("z-client"), (True, 0))
            self.assertEqual(limiter.allow("a-client"), (True, 0))
            db = sqlite3.connect(database)
            try:
                clients = db.execute(
                    "SELECT client_key FROM remote_audit_rate_limits WHERE scope='client'"
                ).fetchall()
            finally:
                db.close()
            self.assertEqual(clients, [("a-client",)])
            allowed, retry_after = limiter.allow("a-client")
            self.assertFalse(allowed)
            self.assertGreaterEqual(retry_after, 1)

    def test_wsgi_sqlite_rate_limit_is_shared_across_service_instances(self):
        import io
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "shared-wsgi-rate-limit.sqlite3"
            services = [
                RemoteAuditService(
                    repository_id=1450173940,
                    identity_verifier=TestIdentityVerifier(),
                    repository=InMemoryAuditRepository(),
                    authorization_policy=TestAllowAuthorizationPolicy(),
                    request_rate_limiter=SQLiteRequestRateLimiter(
                        database, global_rate_per_minute=1, global_burst=1,
                        per_client_rate_per_minute=60, per_client_burst=10,
                    ),
                )
                for _ in range(2)
            ]

            def invoke(service, client):
                environ = {
                    "REQUEST_METHOD": "GET", "PATH_INFO": "/v1/audit/health",
                    "QUERY_STRING": "", "CONTENT_LENGTH": "0",
                    "HTTP_AUTHORIZATION": f"Bearer {self.creator}",
                    "REMOTE_ADDR": client, "wsgi.input": io.BytesIO(b""),
                }
                captured = {}
                def start_response(status, headers):
                    captured["status"] = status
                    captured["headers"] = dict(headers)
                payload = b"".join(service(environ, start_response))
                return captured, json.loads(payload)

            first, _ = invoke(services[0], "198.51.100.10")
            second, error = invoke(services[1], "198.51.100.11")
            self.assertEqual(first["status"], "200 OK")
            self.assertEqual(second["status"], "429 Too Many Requests")
            self.assertGreaterEqual(int(second["headers"]["Retry-After"]), 1)
            self.assertEqual(error["error"]["code"], "rate_limited")

    def test_wsgi_rate_limit_returns_429_with_retry_after(self):
        import io
        limiter = RequestRateLimiter(
            global_rate_per_minute=1, global_burst=1,
            per_client_rate_per_minute=1, per_client_burst=1,
        )
        service = RemoteAuditService(
            repository_id=1450173940,
            identity_verifier=TestIdentityVerifier(),
            repository=InMemoryAuditRepository(),
            authorization_policy=TestAllowAuthorizationPolicy(),
            request_rate_limiter=limiter,
        )

        def invoke():
            environ = {
                "REQUEST_METHOD": "GET",
                "PATH_INFO": "/v1/audit/health",
                "QUERY_STRING": "",
                "CONTENT_LENGTH": "0",
                "HTTP_AUTHORIZATION": f"Bearer {self.creator}",
                "REMOTE_ADDR": "198.51.100.7",
                "wsgi.input": io.BytesIO(b""),
            }
            captured = {}
            def start_response(status, headers):
                captured["status"] = status
                captured["headers"] = dict(headers)
            payload = b"".join(service(environ, start_response))
            return captured, json.loads(payload)

        first, _ = invoke()
        self.assertEqual(first["status"], "200 OK")
        second, error = invoke()
        self.assertEqual(second["status"], "429 Too Many Requests")
        self.assertGreaterEqual(int(second["headers"]["Retry-After"]), 1)
        self.assertEqual(error["error"]["code"], "rate_limited")

    def test_wsgi_request_deadline_returns_504(self):
        import io

        class SlowIdentityVerifier:
            def verify(inner_self, claim):
                time.sleep(0.03)
                return TestIdentityVerifier().verify(claim)

        service = RemoteAuditService(
            repository_id=1450173940,
            identity_verifier=SlowIdentityVerifier(),
            repository=InMemoryAuditRepository(),
            authorization_policy=TestAllowAuthorizationPolicy(),
            request_timeout_seconds=0.01,
        )
        environ = {
            "REQUEST_METHOD": "GET",
            "PATH_INFO": "/v1/audit/health",
            "QUERY_STRING": "",
            "CONTENT_LENGTH": "0",
            "HTTP_AUTHORIZATION": f"Bearer {self.creator}",
            "REMOTE_ADDR": "198.51.100.8",
            "wsgi.input": io.BytesIO(b""),
        }
        captured = {}
        def start_response(status, headers):
            captured["status"] = status
        payload = b"".join(service(environ, start_response))
        self.assertEqual(captured["status"], "504 Gateway Timeout")
        self.assertEqual(json.loads(payload)["error"]["code"], "request_deadline_exceeded")

    def test_wsgi_adapter_rejects_oversized_content_length(self):
        import io
        environ = {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/v1/audit/plans",
            "QUERY_STRING": "",
            "CONTENT_LENGTH": str(64 * 1024 + 1),
            "HTTP_AUTHORIZATION": f"Bearer {self.creator}",
            "wsgi.input": io.BytesIO(b""),
        }
        captured = {}

        def start_response(status, headers):
            captured["status"] = status

        payload = b"".join(self.service(environ, start_response))
        self.assertEqual(captured["status"], "413 Payload Too Large")
        self.assertEqual(json.loads(payload)["error"]["code"], "invalid_request")

    def test_application_service_does_not_import_transport_or_oidc_adapters(self):
        path = Path(__file__).parents[1] / "dorker_agent/audit_service/application.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        imported_modules = [
            node.module for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
        ]
        self.assertFalse(any(
            module and (".adapters" in module or module.endswith("github_oidc"))
            for module in imported_modules
        ))

    def test_wsgi_adapter(self):
        import io
        self.assertIsInstance(self.service, RemoteAuditApplicationService)
        self.assertIsInstance(self.service._wsgi_adapter, RemoteAuditWSGIAdapter)
        body = json.dumps({
            "idempotency_key": "wsgi-plan",
            "plan": self.make_plan(),
        }).encode()
        environ = {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/v1/audit/plans",
            "QUERY_STRING": "",
            "CONTENT_LENGTH": str(len(body)),
            "HTTP_AUTHORIZATION": f"Bearer {self.creator}",
            "wsgi.input": io.BytesIO(body),
        }
        captured = {}
        def start_response(status, headers):
            captured["status"] = status
            captured["headers"] = headers
        payload = b"".join(self.service(environ, start_response))
        self.assertEqual(captured["status"], "200 OK")
        self.assertEqual(json.loads(payload)["sequence"], 1)


class RemoteAuditApplicationUseCaseTests(unittest.TestCase):
    def setUp(self):
        self.repository = InMemoryAuditRepository()
        self.application = RemoteAuditApplicationService(
            repository_id=1450173940,
            identity_verifier=TestIdentityVerifier(),
            repository=self.repository,
            authorization_policy=TestAllowAuthorizationPolicy(),
            approval_evidence_verifier=TestApprovalEvidenceVerifier(),
        )
        self.actor = VerifiedGitHubActor(101, "creator")

    @staticmethod
    def make_plan():
        cutoff = 1_800_000_000_000_000_000
        candidates = []
        canonical = json.dumps(
            {"cutoff_unix_ns": cutoff, "candidates": candidates},
            sort_keys=True, separators=(",", ":"),
        ).encode()
        return {
            "approval_token": hashlib.sha256(canonical).hexdigest(),
            "cutoff_unix_ns": cutoff, "total_bytes": 0, "candidates": candidates,
        }

    def test_use_cases_run_without_http_request_or_response_objects(self):
        result = self.application.create_plan(CreatePlanCommand(
            actor=self.actor,
            idempotency_key="direct-use-case",
            plan=self.make_plan(),
        ))
        self.assertEqual(result.sequence, 1)
        self.assertFalse(result.replayed)

        health = self.application.check_health(CheckAuditHealthQuery(self.actor))
        self.assertTrue(health.ready)
        self.assertEqual(health.mode, "in-memory-test-only")

        page = self.application.list_events(ListAuditEventsQuery(
            actor=self.actor, offset=0, limit=10,
        ))
        self.assertEqual(len(page.events), 1)
        self.assertIsNone(page.next_offset)

    def test_application_module_has_no_http_transport_surface(self):
        path = (
            Path(__file__).parents[1]
            / "dorker_agent/audit_service/application.py"
        )
        tree = ast.parse(path.read_text(encoding="utf-8"))
        imported = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        }
        imported.update(
            node.module
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.module
        )
        forbidden = {"base64", "http", "urllib", "uuid", "wsgiref"}
        self.assertFalse(imported.intersection(forbidden), imported)
        application_class = next(
            node for node in tree.body
            if isinstance(node, ast.ClassDef)
            and node.name == "RemoteAuditApplicationService"
        )
        methods = {
            node.name for node in application_class.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        self.assertNotIn("handle", methods)
        self.assertNotIn("_json", methods)



class StaticJWKS:
    def __init__(self, document):
        self.document = document

    def load(self):
        return self.document


class SignedOIDCServiceTests(unittest.TestCase):
    def setUp(self):
        self.now = int(time.time())
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = self.private_key.public_key().public_numbers()
        self.policy = GitHubOIDCPolicy(
            audience="dorker-artifact-gc",
            repository="loxchi-s/dorker-skills",
            repository_id=1450173940,
            allowed_workflow_refs=(
                "loxchi-s/dorker-skills/.github/workflows/artifact-gc-audit.yml@refs/heads/main",
            ),
            allowed_subjects=("repo:loxchi-s/dorker-skills:environment:artifact-gc",),
            clock_skew_seconds=0,
            max_token_age_seconds=600,
        )
        self.verifier = GitHubActionsOIDCVerifier(
            self.policy,
            StaticJWKS({"keys": [{
                "kty": "RSA", "kid": "service-test", "alg": "RS256", "use": "sig",
                "n": b64url(public.n.to_bytes((public.n.bit_length() + 7) // 8, "big")),
                "e": b64url(public.e.to_bytes((public.e.bit_length() + 7) // 8, "big")),
            }]}),
            clock=lambda: self.now,
        )
        self.repository = InMemoryAuditRepository()
        self.service = RemoteAuditService(
            repository_id=1450173940,
            identity_verifier=self.verifier,
            repository=self.repository,
            authorization_policy=TestAllowAuthorizationPolicy(),
        )

    def signed_token(self, **overrides):
        claims = {
            "iss": "https://token.actions.githubusercontent.com",
            "aud": "dorker-artifact-gc",
            "exp": self.now + 300,
            "iat": self.now,
            "nbf": self.now,
            "repository": "loxchi-s/dorker-skills",
            "repository_id": "1450173940",
            "workflow_ref": "loxchi-s/dorker-skills/.github/workflows/artifact-gc-audit.yml@refs/heads/main",
            "sub": "repo:loxchi-s/dorker-skills:environment:artifact-gc",
            "actor_id": "101",
            "actor": "signed-creator",
        }
        claims.update(overrides)
        header = b64url(b'{"alg":"RS256","kid":"service-test","typ":"JWT"}')
        payload = b64url(json.dumps(claims, separators=(",", ":")).encode())
        signing_input = f"{header}.{payload}".encode("ascii")
        signature = self.private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        return f"{header}.{payload}.{b64url(signature)}"

    def post_plan(self, token):
        cutoff = 1_800_000_000_000_000_000
        candidates = []
        canonical = json.dumps(
            {"cutoff_unix_ns": cutoff, "candidates": candidates},
            sort_keys=True, separators=(",", ":"),
        ).encode()
        plan = {
            "approval_token": hashlib.sha256(canonical).hexdigest(),
            "cutoff_unix_ns": cutoff, "total_bytes": 0, "candidates": candidates,
        }
        status, headers, payload = self.service.handle(
            "POST", "/v1/audit/plans", {"Authorization": f"Bearer {token}"},
            json.dumps({"idempotency_key": "signed-plan", "plan": plan}).encode(),
        )
        return status, json.loads(payload)

    def test_service_verifies_real_rs256_signature_and_policy(self):
        status, result = self.post_plan(self.signed_token())
        self.assertEqual(status, 200)
        self.assertEqual(result["sequence"], 1)
        self.assertEqual(self.repository.list_events(1450173940, 0, 10)[0]["actor_login"], "signed-creator")

    def test_service_rejects_wrong_repository_workflow_and_subject(self):
        for overrides in (
            {"repository_id": "999"},
            {"workflow_ref": "loxchi-s/dorker-skills/.github/workflows/agent-lab-ci.yml@refs/heads/main"},
            {"sub": "repo:loxchi-s/dorker-skills:ref:refs/heads/main"},
            {"aud": "wrong-audience"},
        ):
            status, result = self.post_plan(self.signed_token(**overrides))
            self.assertEqual(status, 401)
            self.assertEqual(result["error"]["code"], "unauthenticated")
        self.assertEqual(self.repository.list_events(1450173940, 0, 10), [])

    def test_service_rejects_modified_jwt_signature(self):
        token = self.signed_token()
        parts = token.split(".")
        signature = bytearray(base64.urlsafe_b64decode(parts[2] + "=" * (-len(parts[2]) % 4)))
        signature[0] ^= 0x01
        parts[2] = b64url(bytes(signature))
        status, result = self.post_plan(".".join(parts))
        self.assertEqual(status, 401)
        self.assertEqual(result["error"]["code"], "unauthenticated")
        self.assertEqual(self.repository.list_events(1450173940, 0, 10), [])


if __name__ == "__main__":
    unittest.main()

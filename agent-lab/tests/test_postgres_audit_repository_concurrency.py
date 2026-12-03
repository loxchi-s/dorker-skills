from __future__ import annotations

import hashlib
from concurrent.futures import ThreadPoolExecutor
from postgres_audit_test_support import VerifiedGitHubActor

from postgres_audit_test_support import (
    AuditServiceError,
    PostgresAuditRepository,
    PostgresAuditRepositoryTestCase,
)


class TestPostgresAuditRepositoryConcurrency(PostgresAuditRepositoryTestCase):
    def test_concurrent_first_appends_are_serialized(self):
        repository_id = self.repository_id + 1

        def write(index: int):
            key = f"parallel-{index}"
            token = hashlib.sha256(key.encode()).hexdigest()
            return self.repository.append(
                repository_id=repository_id,
                idempotency_key=key,
                request_hash=hashlib.sha256((key + "-request").encode()).hexdigest(),
                event_type="gc_plan_created",
                actor=self.actor,
                details={"plan": {"approval_token": token, "index": index}},
                approval_token=token,
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(write, range(8)))
        self.assertTrue(all(not replayed for _, replayed in results))
        events = self.repository.list_events(repository_id, 0, 20)
        self.assertEqual([event["sequence"] for event in events], list(range(1, 9)))
        self.assertTrue(self.repository.verify(repository_id))

    def test_concurrent_same_idempotency_key_returns_one_committed_event(self):
        repository_id = self.repository_id + 4
        key = "parallel-same-key"
        token = hashlib.sha256((key + "-plan").encode()).hexdigest()
        request_hash = hashlib.sha256((key + "-request").encode()).hexdigest()

        def write(_index: int):
            return self.repository.append(
                repository_id=repository_id,
                idempotency_key=key,
                request_hash=request_hash,
                event_type="gc_plan_created",
                actor=self.actor,
                details={"plan": {"approval_token": token, "fixture": key}},
                approval_token=token,
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(write, range(8)))

        events = [event for event, _ in results]
        replay_flags = [replayed for _, replayed in results]
        self.assertEqual(sum(not replayed for replayed in replay_flags), 1)
        self.assertEqual(sum(replayed for replayed in replay_flags), 7)
        self.assertTrue(all(event == events[0] for event in events))
        self.assertEqual(self.repository.list_events(repository_id, 0, 10), [events[0]])
        self.assertTrue(self.repository.verify(repository_id))

    def test_concurrent_idempotency_key_reuse_with_different_payload_conflicts(self):
        repository_id = self.repository_id + 5
        key = "parallel-conflicting-key"
        token = hashlib.sha256((key + "-plan").encode()).hexdigest()

        def write(index: int):
            try:
                return self.repository.append(
                    repository_id=repository_id,
                    idempotency_key=key,
                    request_hash=hashlib.sha256(f"{key}-{index}".encode()).hexdigest(),
                    event_type="gc_plan_created",
                    actor=self.actor,
                    details={"plan": {"approval_token": token, "variant": index}},
                    approval_token=token,
                )
            except AuditServiceError as exc:
                return exc

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(write, range(8)))

        committed = [item for item in results if isinstance(item, tuple)]
        conflicts = [item for item in results if isinstance(item, AuditServiceError)]
        self.assertEqual(len(committed), 1)
        self.assertEqual(len(conflicts), 7)
        self.assertTrue(all(item.code == "idempotency_conflict" for item in conflicts))
        self.assertEqual(len(self.repository.list_events(repository_id, 0, 10)), 1)
        self.assertTrue(self.repository.verify(repository_id))

    def test_concurrent_terminal_decisions_for_one_plan_commit_exactly_one(self):
        repository_id = self.repository_id + 20
        token = hashlib.sha256(b"concurrent-terminal-plan").hexdigest()
        self.append_plan("concurrent-terminal-plan", token, repository_id=repository_id)
        actors = [VerifiedGitHubActor(910002, "reviewer-a"), VerifiedGitHubActor(910003, "reviewer-b")]
        barrier = __import__("threading").Barrier(2)

        def decide(index: int):
            barrier.wait()
            try:
                return self.append_decision(
                    repository_id=repository_id, token=token, key=f"terminal-{index}",
                    actor=actors[index], evidence_id=f"evidence-terminal-{index}",
                    decision="approve" if index == 0 else "reject",
                )
            except AuditServiceError as exc:
                return exc

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(decide, range(2)))
        committed = [item for item in outcomes if isinstance(item, tuple)]
        conflicts = [item for item in outcomes if isinstance(item, AuditServiceError)]
        self.assertEqual(len(committed), 1)
        self.assertEqual(len(conflicts), 1)
        self.assertEqual(conflicts[0].code, "decision_conflict")
        events = self.repository.list_events(repository_id, 0, 10)
        self.assertEqual(len(events), 2)
        self.assertTrue(self.repository.verify(repository_id))

    def test_concurrent_evidence_replay_across_plans_consumes_once(self):
        repository_id = self.repository_id + 21
        tokens = [hashlib.sha256(f"evidence-plan-{i}".encode()).hexdigest() for i in range(2)]
        for index, token in enumerate(tokens):
            self.append_plan(f"evidence-plan-{index}", token, repository_id=repository_id)
        actors = [VerifiedGitHubActor(910004, "reviewer-c"), VerifiedGitHubActor(910005, "reviewer-d")]
        barrier = __import__("threading").Barrier(2)

        def decide(index: int):
            barrier.wait()
            try:
                return self.append_decision(
                    repository_id=repository_id, token=tokens[index], key=f"evidence-race-{index}",
                    actor=actors[index], evidence_id="same-evidence-id",
                )
            except AuditServiceError as exc:
                return exc

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(decide, range(2)))
        committed = [item for item in outcomes if isinstance(item, tuple)]
        rejected = [item for item in outcomes if isinstance(item, AuditServiceError)]
        self.assertEqual(len(committed), 1)
        self.assertEqual(len(rejected), 1)
        self.assertEqual(rejected[0].code, "approval_evidence_replayed")
        self.assertEqual(len(self.repository.list_events(repository_id, 0, 10)), 3)
        self.assertTrue(self.repository.verify(repository_id))

from __future__ import annotations

import ast
from dataclasses import FrozenInstanceError, is_dataclass
from pathlib import Path
import unittest

from dorker_agent.artifacts import VerifiedGitHubActor
from dorker_agent.audit_service.contracts import (
    AuditEventPage,
    AuditHealthResult,
    CheckAuditHealthQuery,
    CreatePlanCommand,
    ListAuditEventsQuery,
    LookupIdempotencyQuery,
    OperationResult,
    RecordDecisionCommand,
    RemoteAuditUseCases,
)


class ApplicationContractTests(unittest.TestCase):
    def test_commands_and_results_are_frozen_dataclasses(self):
        actor = VerifiedGitHubActor(101, "reviewer")
        command = CreatePlanCommand(
            actor=actor,
            idempotency_key="plan-1",
            plan={"approval_token": "a" * 64},
        )
        self.assertTrue(is_dataclass(command))
        with self.assertRaises(FrozenInstanceError):
            command.idempotency_key = "changed"

        self.assertTrue(is_dataclass(RecordDecisionCommand))
        self.assertTrue(is_dataclass(CheckAuditHealthQuery))
        self.assertTrue(is_dataclass(LookupIdempotencyQuery))
        self.assertTrue(is_dataclass(ListAuditEventsQuery))
        self.assertTrue(is_dataclass(OperationResult))
        self.assertTrue(is_dataclass(AuditHealthResult))
        self.assertTrue(is_dataclass(AuditEventPage))

    def test_application_contract_has_no_transport_dependencies(self):
        path = (
            Path(__file__).parents[1]
            / "dorker_agent/audit_service/contracts.py"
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
        forbidden = ("json", "http", "wsgi", "urllib", "starlette", "fastapi")
        self.assertFalse(
            any(
                name == item or name.startswith(item + ".")
                for name in imported
                for item in forbidden
            ),
            imported,
        )

    def test_use_case_port_exposes_application_operations_only(self):
        expected = {
            "create_plan",
            "record_decision",
            "check_health",
            "lookup_idempotency",
            "list_events",
        }
        actual = {
            name
            for name, value in RemoteAuditUseCases.__dict__.items()
            if callable(value) and not name.startswith("_")
        }
        self.assertEqual(actual, expected)


if __name__ == "__main__":
    unittest.main()

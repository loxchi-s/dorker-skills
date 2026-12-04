"""Application-layer isolation and direct-use-case tests."""

import ast
import hashlib
import json
import unittest
from pathlib import Path

from dorker_agent.audit_service.application import RemoteAuditApplicationService
from dorker_agent.audit_service.contracts import (
    CheckAuditHealthQuery,
    CreatePlanCommand,
    ListAuditEventsQuery,
)
from dorker_agent.audit_service.adapters.wsgi import RemoteAuditWSGIAdapter
from dorker_agent.artifacts import VerifiedGitHubActor
from dorker_agent.remote_audit_service import InMemoryAuditRepository
from audit_service_test_support import (
    RemoteAuditServiceTestBase,
    TestIdentityVerifier,
    TestApprovalEvidenceVerifier,
    TestAllowAuthorizationPolicy,
)


class AuditApplicationBoundaryTests(RemoteAuditServiceTestBase):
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

    def test_health_uses_declared_repository_port_not_optional_readiness(self):
        class LegacyRepository(InMemoryAuditRepository):
            def readiness(self, repository_id):
                raise AssertionError("optional adapter capability must not be probed")

        application = RemoteAuditApplicationService(
            repository_id=1450173940,
            identity_verifier=TestIdentityVerifier(),
            repository=LegacyRepository(),
            authorization_policy=TestAllowAuthorizationPolicy(),
        )
        health = application.check_health(CheckAuditHealthQuery(self.actor))
        self.assertTrue(health.ready)
        self.assertEqual(health.mode, "in-memory-test-only")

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

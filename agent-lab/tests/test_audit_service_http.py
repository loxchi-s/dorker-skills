"""HTTP request validation and security behavior tests."""

import json

from audit_service_test_support import RemoteAuditServiceTestBase


class AuditHTTPTests(RemoteAuditServiceTestBase):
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

    def test_malformed_url_and_query_are_client_errors(self):
        status, error = self.request(
            "GET", "http://[::1", token=self.creator,
        )
        self.assertEqual(status, 400)
        self.assertEqual(error["error"]["code"], "invalid_request")

        status, error = self.request(
            "GET", "/v1/audit/events?limit", token=self.creator,
        )
        self.assertEqual(status, 400)
        self.assertEqual(error["error"]["code"], "invalid_request")

    def test_application_type_error_is_not_relabelled_as_bad_request(self):
        def fail(query):
            raise TypeError("internal application defect")

        self.service.check_health = fail
        with self.assertRaisesRegex(TypeError, "internal application defect"):
            self.service.handle(
                "GET", "/v1/audit/health",
                {"Authorization": f"Bearer {self.creator}"}, b"",
            )

    def test_cursor_rejects_non_base64_characters(self):
        status, error = self.request(
            "GET", "/v1/audit/events?limit=1&cursor=M!A",
            token=self.creator,
        )
        self.assertEqual(status, 400)
        self.assertEqual(error["error"]["code"], "invalid_request")

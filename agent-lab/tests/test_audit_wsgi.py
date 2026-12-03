""""WSGI adapter and request deadline tests."""

import json
import time

from dorker_agent.audit_service.adapters.wsgi import RemoteAuditWSGIAdapter
from dorker_agent.audit_service.application import RemoteAuditApplicationService
from dorker_agent.remote_audit_service import (
    InMemoryAuditRepository,
    RemoteAuditService,
    RequestRateLimiter,
)
from audit_service_test_support import (
    RemoteAuditServiceTestBase,
    TestIdentityVerifier,
    TestAllowAuthorizationPolicy,
)


class AuditWSGITests(RemoteAuditServiceTestBase):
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

    def test_wsgi_preserves_falsey_custom_rate_limiter(self):
        import io

        class FalseyRateLimiter:
            def __init__(inner_self):
                inner_self.clients = []

            def __bool__(inner_self):
                return False

            def allow(inner_self, client_key):
                inner_self.clients.append(client_key)
                return True, 0

        limiter = FalseyRateLimiter()
        service = RemoteAuditService(
            repository_id=1450173940,
            identity_verifier=TestIdentityVerifier(),
            repository=InMemoryAuditRepository(),
            authorization_policy=TestAllowAuthorizationPolicy(),
            request_rate_limiter=limiter,
        )
        environ = {
            "REQUEST_METHOD": "GET",
            "PATH_INFO": "/v1/audit/health",
            "QUERY_STRING": "",
            "CONTENT_LENGTH": "0",
            "HTTP_AUTHORIZATION": f"Bearer {self.creator}",
            "REMOTE_ADDR": "198.51.100.9",
            "wsgi.input": io.BytesIO(b""),
        }
        captured = {}

        def start_response(status, headers):
            captured["status"] = status

        payload = b"".join(service(environ, start_response))
        self.assertEqual(captured["status"], "200 OK")
        self.assertEqual(limiter.clients, ["198.51.100.9"])
        self.assertEqual(json.loads(payload)["ready"], True)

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
"
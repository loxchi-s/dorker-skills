"""WSGI outbound rate-limiter error boundary tests."""

import json
import unittest

from dorker_agent.audit_service.adapters.wsgi import RemoteAuditWSGIAdapter
from dorker_agent.audit_service.errors import AdapterError


class _FailingRateLimiter:
    def allow(self, client_key):
        raise AdapterError(
            "rate_limit_store_unavailable",
            "shared rate-limit storage is unavailable",
            retryable=True,
        )


class WSGIRateLimiterErrorBoundaryTests(unittest.TestCase):
    def test_transport_maps_adapter_error_to_service_unavailable(self):
        adapter = RemoteAuditWSGIAdapter(
            handle=lambda *args: (200, {}, b""),
            error_response=lambda status, code, message, request_id, retryable=False: (
                status,
                {},
                json.dumps({"error": {"code": code, "retryable": retryable}}).encode(),
            ),
            request_rate_limiter=_FailingRateLimiter(),
            request_timeout_seconds=1,
        )
        captured = {}

        def start_response(status, headers):
            captured["status"] = status
            captured["headers"] = dict(headers)

        payload = b"".join(adapter({"REMOTE_ADDR": "192.0.2.1"}, start_response))
        self.assertEqual(captured["status"], "503 Service Unavailable")
        self.assertEqual(captured["headers"]["Retry-After"], "1")
        self.assertEqual(
            json.loads(payload)["error"]["code"],
            "rate_limit_store_unavailable",
        )
        self.assertTrue(json.loads(payload)["error"]["retryable"])


if __name__ == "__main__":
    unittest.main()

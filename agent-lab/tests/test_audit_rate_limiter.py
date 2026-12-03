"""Rate-limiter and multi-instance WSGI tests."""

import json
import sqlite3
import tempfile
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

from dorker_agent.remote_audit_service import (
    InMemoryAuditRepository,
    RemoteAuditService,
    RequestRateLimiter,
    SQLiteRequestRateLimiter,
)
from audit_service_test_support import (
    RemoteAuditServiceTestBase,
    TestIdentityVerifier,
    TestAllowAuthorizationPolicy,
)


class AuditRateLimiterTests(RemoteAuditServiceTestBase):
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

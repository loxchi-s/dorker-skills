"""SQLite-backed shared rate limiter for workers on one host."""
from __future__ import annotations

from math import ceil
import os
import sqlite3
import stat
import time
from pathlib import Path
from typing import Callable

from ..errors import AuditServiceError


class SQLiteRequestRateLimiter:
    """Atomic shared rate limiter for WSGI workers on one host.

    All workers must use the same local SQLite database file. This is not a
    distributed limiter and must not use a network filesystem.
    """

    def __init__(
        self, database: str | Path, *, global_rate_per_minute: float = 30,
        global_burst: int = 5, per_client_rate_per_minute: float = 10,
        per_client_burst: int = 3, max_clients: int = 2048,
        busy_timeout_ms: int = 1000, clock: Callable[[], float] = time.time,
    ) -> None:
        rates = (global_rate_per_minute, per_client_rate_per_minute)
        if any(isinstance(v, bool) or not isinstance(v, (int, float)) or v <= 0 for v in rates):
            raise ValueError("request rates must be positive numbers")
        limits = (global_burst, per_client_burst, max_clients, busy_timeout_ms)
        if any(isinstance(v, bool) or not isinstance(v, int) or v < 1 for v in limits[:3]):
            raise ValueError("burst and max_clients values must be positive integers")
        if isinstance(busy_timeout_ms, bool) or not isinstance(busy_timeout_ms, int) or busy_timeout_ms < 0:
            raise ValueError("busy_timeout_ms must be a non-negative integer")
        raw = str(database)
        if not raw or raw == ":memory:" or not Path(raw).is_absolute():
            raise ValueError("an absolute SQLite database file path is required")
        if not callable(clock):
            raise TypeError("clock must be callable")
        self._database = raw
        self._global_rate = float(global_rate_per_minute) / 60.0
        self._global_capacity = float(global_burst)
        self._client_rate = float(per_client_rate_per_minute) / 60.0
        self._client_capacity = float(per_client_burst)
        self._max_clients = max_clients
        self._busy_timeout_ms = busy_timeout_ms
        self._clock = clock
        Path(raw).parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(raw, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            info = os.lstat(raw)
            if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o077:
                raise ValueError("rate-limit database must be a regular file with owner-only permissions")
        else:
            os.close(fd)
        db = self._connect()
        try:
            db.execute("""
                CREATE TABLE IF NOT EXISTS remote_audit_rate_limits (
                    scope TEXT NOT NULL,
                    client_key TEXT NOT NULL,
                    tokens REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    PRIMARY KEY(scope, client_key)
                )
            """)
        finally:
            db.close()

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(
            self._database, timeout=self._busy_timeout_ms / 1000,
            isolation_level=None,
        )
        db.execute(f"PRAGMA busy_timeout={self._busy_timeout_ms}")
        return db

    @staticmethod
    def _refill(tokens: float, updated: float, now: float, rate: float, capacity: float) -> tuple[float, float]:
        return min(capacity, tokens + max(0.0, now - updated) * rate), now

    def allow(self, client_key: str) -> tuple[bool, int]:
        if not isinstance(client_key, str) or not client_key or len(client_key) > 128:
            client_key = "unknown"
        now = self._clock()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            rows = {}
            for scope, key, capacity in (
                ("global", "*", self._global_capacity),
                ("client", client_key, self._client_capacity),
            ):
                row = db.execute(
                    "SELECT tokens, updated_at FROM remote_audit_rate_limits WHERE scope=? AND client_key=?",
                    (scope, key),
                ).fetchone()
                if row is None:
                    tokens, updated = capacity, now
                else:
                    rate = self._global_rate if scope == "global" else self._client_rate
                    tokens, updated = self._refill(float(row[0]), float(row[1]), now, rate, capacity)
                rows[(scope, key)] = (tokens, updated)

            global_tokens, global_updated = rows[("global", "*")]
            client_tokens, client_updated = rows[("client", client_key)]
            global_wait = max(0.0, (1.0 - global_tokens) / self._global_rate)
            client_wait = max(0.0, (1.0 - client_tokens) / self._client_rate)
            allowed = global_wait <= 0.0 and client_wait <= 0.0
            if allowed:
                global_tokens -= 1.0
                client_tokens -= 1.0

            db.executemany(
                "INSERT INTO remote_audit_rate_limits(scope, client_key, tokens, updated_at) "
                "VALUES (?, ?, ?, ?) ON CONFLICT(scope, client_key) DO UPDATE SET "
                "tokens=excluded.tokens, updated_at=excluded.updated_at",
                (
                    ("global", "*", global_tokens, global_updated),
                    ("client", client_key, client_tokens, client_updated),
                ),
            )
            db.execute(
                "DELETE FROM remote_audit_rate_limits WHERE scope='client' AND client_key != ? "
                "AND client_key NOT IN (SELECT client_key FROM remote_audit_rate_limits "
                "WHERE scope='client' AND client_key != ? "
                "ORDER BY updated_at DESC, client_key DESC LIMIT ?)",
                (client_key, client_key, self._max_clients - 1),
            )
            db.commit()
            return (True, 0) if allowed else (False, max(1, ceil(max(global_wait, client_wait))))
        except sqlite3.DatabaseError as exc:
            if db.in_transaction:
                db.rollback()
            raise AuditServiceError(
                503, "rate_limit_store_unavailable",
                "shared rate-limit storage is unavailable", retryable=True,
            ) from exc
        finally:
            db.close()

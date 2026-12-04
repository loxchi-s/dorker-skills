"""Core contracts and deterministic primitives shared by audit adapters."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass


class AuditServiceError(RuntimeError):
    def __init__(self, status: int, code: str, message: str, *, retryable: bool = False):
        super().__init__(message)
        self.status = status
        self.code = code
        self.retryable = retryable


@dataclass(frozen=True, slots=True)
class GitHubActorClaim:
    github_id: int
    login: str
    oidc_token: str


@dataclass(frozen=True, slots=True)
class VerifiedGitHubActor:
    github_id: int
    login: str


@dataclass(frozen=True)
class AuthorizationResult:
    allowed: bool
    decision_id: str
    policy_version: str


@dataclass(frozen=True)
class VerifiedApprovalEvidence:
    issuer: str
    evidence_id: str
    repository_id: int
    plan_token: str
    decision: str
    reviewer_actor_id: int
    evidence_digest: str


_ZERO_HASH = "0" * 64

def _canonical_hash(value: dict[str, object]) -> str:
    try:
        encoded = json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise AuditServiceError(400, "invalid_request", "request is not canonical JSON") from exc
    return hashlib.sha256(encoded).hexdigest()


def _event_hash(event: dict[str, object]) -> str:
    payload = {key: value for key, value in event.items() if key != "event_hash"}
    return _canonical_hash(payload)

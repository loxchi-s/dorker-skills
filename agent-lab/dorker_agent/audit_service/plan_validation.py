"""Validation for audit commands and canonical GC plans."""

from __future__ import annotations

import hashlib
import json
import re

from .errors import ApplicationError

_KEY = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")


def is_digest(value: object) -> bool:
    return isinstance(value, str) and bool(_DIGEST.fullmatch(value))


def validate_key(value: object) -> str:
    if not isinstance(value, str) or not _KEY.fullmatch(value):
        raise ApplicationError("invalid_request", "idempotency key is invalid")
    return value


def validate_plan(value: object) -> tuple[str, dict[str, object]]:
    if not isinstance(value, dict) or set(value) != {
        "approval_token", "cutoff_unix_ns", "total_bytes", "candidates",
    }:
        raise ApplicationError("invalid_request", "plan fields do not match contract")
    token = value["approval_token"]
    cutoff = value["cutoff_unix_ns"]
    total = value["total_bytes"]
    candidates = value["candidates"]
    if not is_digest(token):
        raise ApplicationError("invalid_request", "approval_token is invalid")
    if isinstance(cutoff, bool) or not isinstance(cutoff, int) or cutoff < 0:
        raise ApplicationError("invalid_request", "cutoff_unix_ns is invalid")
    if isinstance(total, bool) or not isinstance(total, int) or total < 0:
        raise ApplicationError("invalid_request", "total_bytes is invalid")
    if not isinstance(candidates, list) or len(candidates) > 100:
        raise ApplicationError("invalid_request", "candidates must contain at most 100 items")

    normalized = []
    seen = set()
    for item in candidates:
        if not isinstance(item, dict) or set(item) != {
            "sha256", "size_bytes", "mtime_unix_ns",
        }:
            raise ApplicationError("invalid_request", "candidate fields are invalid")
        digest, size, mtime = item["sha256"], item["size_bytes"], item["mtime_unix_ns"]
        if not is_digest(digest) or digest in seen:
            raise ApplicationError("invalid_request", "candidate digest is invalid or duplicated")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ApplicationError("invalid_request", "candidate size_bytes is invalid")
        if (
            isinstance(mtime, bool) or not isinstance(mtime, int)
            or mtime < 0 or mtime > cutoff
        ):
            raise ApplicationError("invalid_request", "candidate mtime_unix_ns is invalid")
        seen.add(digest)
        normalized.append({
            "sha256": digest, "size_bytes": size, "mtime_unix_ns": mtime,
        })

    ordered = sorted(normalized, key=lambda row: (row["mtime_unix_ns"], row["sha256"]))
    if normalized != ordered:
        raise ApplicationError("invalid_request", "candidates are not canonically ordered")
    if sum(row["size_bytes"] for row in normalized) != total:
        raise ApplicationError("invalid_request", "total_bytes does not match candidates")

    payload = {"cutoff_unix_ns": cutoff, "candidates": normalized}
    digest = hashlib.sha256(json.dumps(
        payload, sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")).hexdigest()
    if digest != token:
        raise ApplicationError("integrity_violation", "approval token does not match plan")
    return token, {
        "approval_token": token, "cutoff_unix_ns": cutoff,
        "total_bytes": total, "candidates": normalized,
    }


# Compatibility export retained for the legacy service facade.
_validate_plan = validate_plan

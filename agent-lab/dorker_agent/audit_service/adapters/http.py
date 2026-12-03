"""HTTP adapter for validated requests and transport error mapping."""

from __future__ import annotations

import uuid
from urllib.parse import urlsplit

from ..application import RemoteAuditApplicationService
from ..constants import MAX_REQUEST_BODY_BYTES
from ..errors import ApplicationError, AuditServiceError
from .http_parsing import (
    MAX_BODY_BYTES as _MAX_BODY_BYTES,
    claim_from_bearer as _claim_from_bearer,
    strict_object as _strict_object,
)
from .http_responses import (
    HTTP_STATUS_BY_APPLICATION_CODE as _HTTP_STATUS_BY_APPLICATION_CODE,
    error_response,
    json_response,
    success,
)
from .http_routes import AuditHTTPRoutes


class RemoteAuditHTTPAdapter:
    """Validate HTTP envelopes and delegate endpoint work to route handlers."""

    def __init__(self, application: RemoteAuditApplicationService) -> None:
        self._routes = AuditHTTPRoutes(application)

    def handle(
        self, method: str, target: str, headers: dict[str, str] | None = None,
        body: bytes = b"",
    ) -> tuple[int, dict[str, str], bytes]:
        request_id = str(uuid.uuid4())
        try:
            if not isinstance(method, str) or method not in {"GET", "POST"}:
                raise AuditServiceError(400, "invalid_request", "HTTP method is invalid")
            if not isinstance(target, str) or not target or len(target) > 4096:
                raise AuditServiceError(
                    400, "invalid_request", "request target is invalid or oversized",
                )
            if not isinstance(body, bytes):
                raise AuditServiceError(400, "invalid_request", "request body must be bytes")
            if headers is not None and not isinstance(headers, dict):
                raise AuditServiceError(400, "invalid_request", "request headers are invalid")
            if headers is not None and any(
                not isinstance(key, str) or not isinstance(value, str)
                for key, value in headers.items()
            ):
                raise AuditServiceError(400, "invalid_request", "request headers are invalid")
            normalized_headers = {
                key.lower(): value for key, value in (headers or {}).items()
            }
            if len(body) > MAX_REQUEST_BODY_BYTES:
                raise AuditServiceError(
                    413, "invalid_request", "request body exceeds 64 KiB",
                )
            parsed = urlsplit(target)
            if parsed.fragment:
                raise AuditServiceError(
                    400, "invalid_request", "URL fragment is not allowed",
                )
            return self._routes.dispatch(
                method, parsed.path, parsed.query,
                normalized_headers, body, request_id,
            )
        except ApplicationError as exc:
            status = _HTTP_STATUS_BY_APPLICATION_CODE.get(exc.code, 500)
            return error_response(status, exc.code, str(exc), request_id, exc.retryable)
        except AuditServiceError as exc:
            return error_response(
                exc.status, exc.code, str(exc), request_id, exc.retryable,
            )
        except (ValueError, TypeError, RecursionError):
            return error_response(
                400, "invalid_request", "request fields are invalid", request_id,
            )

    @classmethod
    def error(
        cls, status: int, code: str, message: str, request_id: str,
        retryable: bool = False,
    ) -> tuple[int, dict[str, str], bytes]:
        return error_response(status, code, message, request_id, retryable)


_MAX_BODY_BYTES = MAX_BODY_BYTES

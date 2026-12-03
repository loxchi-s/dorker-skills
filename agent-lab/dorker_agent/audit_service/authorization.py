"""Authorization policy evaluation at the application boundary."""

from __future__ import annotations

from ..artifacts import VerifiedGitHubActor
from .errors import AdapterError, ApplicationError, application_error_from_adapter
from .models import AuthorizationResult
from .ports import AuthorizationPolicy


def authorize(
    policy: AuthorizationPolicy, repository_id: int,
    actor: VerifiedGitHubActor, operation: str,
    plan_token: str | None = None,
) -> AuthorizationResult:
    try:
        result = policy.authorize(
            actor=actor, operation=operation,
            repository_id=repository_id, plan_token=plan_token,
        )
    except ApplicationError:
        raise
    except AdapterError as exc:
        raise application_error_from_adapter(exc) from exc
    except Exception as exc:
        raise ApplicationError(
            "authorization_unavailable",
            "authorization policy could not be evaluated", retryable=True,
        ) from exc

    if (
        not isinstance(result, AuthorizationResult)
        or type(result.allowed) is not bool
        or not isinstance(result.decision_id, str) or not result.decision_id
        or not isinstance(result.policy_version, str) or not result.policy_version
    ):
        raise ApplicationError(
            "authorization_unavailable",
            "authorization policy returned an invalid result", retryable=True,
        )
    if not result.allowed:
        raise ApplicationError("forbidden", "operation is not authorized")
    return result

"""Application and compatibility errors for the remote audit service."""


class ApplicationError(RuntimeError):
    """A transport-independent use-case failure."""

    def __init__(
        self, code: str, message: str, *, retryable: bool = False,
    ) -> None:
        super().__init__(message)
        if not isinstance(code, str) or not code:
            raise ValueError("code must be a non-empty string")
        self.code = code
        self.retryable = retryable


class AdapterError(RuntimeError):
    """A transport-neutral failure raised by an outbound port adapter."""

    def __init__(
        self, code: str, message: str, *, retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.retryable = retryable


class AuditServiceError(AdapterError):
    """Legacy adapter failure retaining its historical HTTP status field."""

    def __init__(
        self, status: int, code: str, message: str, *, retryable: bool = False,
    ) -> None:
        super().__init__(code, message, retryable=retryable)
        self.status = status


def application_error_from_adapter(error: AdapterError) -> ApplicationError:
    """Translate an outbound adapter failure into the application contract."""
    return ApplicationError(error.code, str(error), retryable=error.retryable)

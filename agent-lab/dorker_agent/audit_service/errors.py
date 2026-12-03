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


class AuditServiceError(RuntimeError):
    """Legacy adapter/transport failure carrying an HTTP response status."""

    def __init__(
        self, status: int, code: str, message: str, *, retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.retryable = retryable

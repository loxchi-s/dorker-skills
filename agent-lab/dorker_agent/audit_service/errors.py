"""Application errors for the remote audit service."""


class AuditServiceError(RuntimeError):
    """A controlled service failure with an HTTP-neutral status code."""

    def __init__(
        self, status: int, code: str, message: str, *, retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.retryable = retryable

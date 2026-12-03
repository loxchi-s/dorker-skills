"""Transport adapters for the audit application service."""

from .wsgi import RemoteAuditWSGIAdapter

__all__ = ["RemoteAuditWSGIAdapter"]

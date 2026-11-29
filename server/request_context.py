"""Per-HTTP-request trace metadata, isolated across concurrent handler threads."""
from contextvars import ContextVar

request_id: ContextVar[str | None] = ContextVar("request_id", default=None)
attempt_started: ContextVar[float | None] = ContextVar("attempt_started", default=None)

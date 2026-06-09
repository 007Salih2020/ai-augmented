"""Logging helpers with correlation ID support."""

from __future__ import annotations

import contextvars
import logging


correlation_id_var: contextvars.ContextVar[str] = contextvars.ContextVar(
    "correlation_id", default="-"
)


class CorrelationIdFilter(logging.Filter):
    """Inject the current request correlation ID into log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.correlation_id = correlation_id_var.get()
        return True


def configure_logging(log_level: str = "INFO") -> None:
    """Configure root logging once."""
    root_logger = logging.getLogger()
    if getattr(root_logger, "_ai_augmented_configured", False):
        return

    handler = logging.StreamHandler()
    handler.setFormatter(
        logging.Formatter(
            "%(asctime)s %(levelname)s [%(correlation_id)s] %(name)s - %(message)s"
        )
    )
    handler.addFilter(CorrelationIdFilter())

    root_logger.handlers.clear()
    root_logger.addHandler(handler)
    root_logger.setLevel(log_level.upper())
    root_logger._ai_augmented_configured = True  # type: ignore[attr-defined]


def set_correlation_id(value: str) -> contextvars.Token[str]:
    """Set the active correlation ID."""
    return correlation_id_var.set(value)


def reset_correlation_id(token: contextvars.Token[str]) -> None:
    """Restore the prior correlation ID state."""
    correlation_id_var.reset(token)

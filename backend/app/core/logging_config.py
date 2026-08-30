import json
import logging
import sys
from datetime import datetime, timezone
from typing import Any
from .config import settings


class JSONFormatter(logging.Formatter):
    """Formats log records as structured JSON for enterprise observability pipelines."""

    def format(self, record: logging.LogRecord) -> str:
        log_obj: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "line": record.lineno,
        }

        # Include custom context attributes if passed in extra
        if hasattr(record, "incident_id"):
            log_obj["incident_id"] = record.incident_id
        if hasattr(record, "stage"):
            log_obj["stage"] = record.stage
        if hasattr(record, "trace_id"):
            log_obj["trace_id"] = record.trace_id

        if record.exc_info:
            log_obj["exception"] = self.formatException(record.exc_info)

        return json.dumps(log_obj)


def setup_logging() -> None:
    root_logger = logging.getLogger()
    root_logger.setLevel(getattr(logging, settings.LOG_LEVEL.upper(), logging.INFO))

    # Remove existing handlers
    for handler in list(root_logger.handlers):
        root_logger.removeHandler(handler)

    handler = logging.StreamHandler(sys.stdout)
    if settings.STRUCTURED_LOGGING:
        handler.setFormatter(JSONFormatter())
    else:
        handler.setFormatter(
            logging.Formatter("[%(asctime)s] [%(levelname)s] [%(name)s] %(message)s")
        )

    root_logger.addHandler(handler)


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"nexus_sre.{name}")

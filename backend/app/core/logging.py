"""Structured JSON logging with correlation IDs and secret redaction."""

from __future__ import annotations

import json
import logging
import re
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Any

request_id_var: ContextVar[str] = ContextVar("request_id", default="-")

_REDACT_PATTERNS = [
    re.compile(r"(Bearer\s+)[A-Za-z0-9._\-+/=]+", re.IGNORECASE),
    re.compile(r"(AIza[0-9A-Za-z_\-]{20,})"),
    re.compile(r"(sk-[0-9A-Za-z_\-]{20,})"),
    re.compile(r"(po_live_[0-9A-Za-z_\-]{12,})"),
    re.compile(r"((?:password|secret|token|api[_-]?key|authorization)[\"']?\s*[:=]\s*[\"']?)([^\"'\s,;]{4,})", re.IGNORECASE),
]


def redact_secrets(text: str) -> str:
    """Mask API keys, bearer tokens, passwords, and provider credentials."""
    if not text:
        return text
    out = str(text)
    out = _REDACT_PATTERNS[0].sub(r"\1[REDACTED]", out)
    out = _REDACT_PATTERNS[1].sub("[REDACTED_GOOGLE_KEY]", out)
    out = _REDACT_PATTERNS[2].sub("[REDACTED_API_KEY]", out)
    out = _REDACT_PATTERNS[3].sub("[REDACTED_PULSEOPS_KEY]", out)
    out = _REDACT_PATTERNS[4].sub(r"\1[REDACTED]", out)
    return out


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "request_id": request_id_var.get("-"),
            "message": redact_secrets(record.getMessage()),
        }
        if record.exc_info:
            payload["exception"] = redact_secrets(self.formatException(record.exc_info))
        if hasattr(record, "extra_fields") and isinstance(record.extra_fields, dict):
            payload["context"] = {
                k: redact_secrets(str(v)) if isinstance(v, str) else v
                for k, v in record.extra_fields.items()
            }
        return json.dumps(payload, default=str)


def configure_logging(debug: bool = False) -> None:
    root = logging.getLogger()
    root.setLevel(logging.DEBUG if debug else logging.INFO)
    if not root.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(JsonFormatter())
        root.addHandler(handler)
    else:
        for h in root.handlers:
            h.setFormatter(JsonFormatter())


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)

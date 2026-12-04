import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from app.core.config import settings
from app.core.sanitizer.sanitizer import scan_text

DEFAULT_AUDIT_LOG = Path("logs/audit.jsonl")


def _redact_value(val: Any, active_secrets: list[str]) -> Any:
    if isinstance(val, dict):
        return {str(k): _redact_value(v, active_secrets) for k, v in val.items()}
    if isinstance(val, list):
        return [_redact_value(item, active_secrets) for item in val]
    if val is None or isinstance(val, (int, float, bool)):
        return val

    text_val = str(val)
    for secret_item in active_secrets:
        if secret_item and secret_item in text_val:
            return "[REDACTED_SECRET]"

    if not scan_text(text_val).is_clean:
        return "[REDACTED_SECRET]"

    return val


def write_audit_event(
    event: str,
    status: str,
    details: dict[str, Any] | None = None,
    log_path: str | Path | None = None,
    audit_log_path: str | Path | None = None,
) -> None:
    """Catat event keamanan ke format JSONL setelah memastikan tidak ada secret yang bocor."""
    active_secrets = settings.get_active_secret_values()
    safe_details = _redact_value(details or {}, active_secrets)

    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event,
        "status": status,
        "details": safe_details,
    }

    target = Path(audit_log_path or log_path or DEFAULT_AUDIT_LOG)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")

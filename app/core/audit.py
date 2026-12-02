import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from app.core.sanitizer.sanitizer import scan_text

DEFAULT_AUDIT_LOG = Path("logs/audit.jsonl")


def write_audit_event(
    event: str,
    status: str,
    details: dict[str, Any] | None = None,
    log_path: str | Path = DEFAULT_AUDIT_LOG,
) -> None:
    """Catat event keamanan ke format JSONL setelah memastikan tidak ada secret yang bocor."""
    safe_details: dict[str, Any] = {}
    for key, val in (details or {}).items():
        text_val = str(val)
        if not scan_text(text_val).is_clean:
            safe_details[key] = "[REDACTED_SECRET]"
        else:
            safe_details[key] = val

    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event,
        "status": status,
        "details": safe_details,
    }

    target = Path(log_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
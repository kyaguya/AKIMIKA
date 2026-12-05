# app/core/audit.py
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from app.core.config import settings
from app.core.sanitizer.sanitizer import scan_text
from app.SOC.model import SecurityEvent, ThreatSeverity
from app.SOC.responder import soc_responder

DEFAULT_AUDIT_LOG = Path("logs/audit.jsonl")

_STATUS_TO_SEVERITY: dict[str, ThreatSeverity] = {
    "rejected": ThreatSeverity.LOW,
    "error": ThreatSeverity.LOW,
    "failed": ThreatSeverity.MEDIUM,
    "denied": ThreatSeverity.MEDIUM,
    "blocked": ThreatSeverity.HIGH,
}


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
    """Catat event keamanan ke format JSONL dan teruskan telemetri ancaman ke SOC."""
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

    normalized_status = status.lower()
    if normalized_status in _STATUS_TO_SEVERITY:
        actor_id = str(
            safe_details.get("user_id")
            or safe_details.get("session_id")
            or safe_details.get("ip")
            or "anonymous"
        )
        channel = str(safe_details.get("channel") or "api")
        soc_responder.ingest(
            SecurityEvent(
                source=event.split(".")[0] if "." in event else "audit",
                event_type=f"{event}:{normalized_status}",
                actor_id=actor_id,
                channel=channel,
                severity=_STATUS_TO_SEVERITY[normalized_status],
                details=safe_details,
            )
        )
# app/SOC/model.py
from datetime import datetime, timezone
from enum import Enum
from typing import Any
from pydantic import BaseModel, Field


class ThreatSeverity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ContainmentAction(str, Enum):
    NONE = "none"
    WARN = "warn"
    THROTTLE = "throttle"
    QUARANTINE_ACTOR = "quarantine_actor"
    LOCKDOWN_CHANNEL = "lockdown_channel"


class SecurityEvent(BaseModel):
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    source: str  # contoh: "auth", "sanitizer", "discord", "whatsapp", "tools", "auditor"
    event_type: str  # contoh: "prompt_injection", "secret_leak_attempt", "auth_brute_force"
    actor_id: str = "anonymous"  # user_id, session_id, atau IP
    channel: str = "api"
    severity: ThreatSeverity = ThreatSeverity.LOW
    risk_score: int = Field(default=10, ge=0, le=100)
    details: dict[str, Any] = Field(default_factory=dict)


class IncidentRecord(BaseModel):
    incident_id: str
    created_at: str
    actor_id: str
    channel: str
    total_risk_score: int
    trigger_events: list[str]
    action_taken: ContainmentAction
    expires_at: float | None = None
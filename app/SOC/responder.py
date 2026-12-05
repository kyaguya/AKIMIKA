# app/SOC/responder.py
import time
import uuid
from collections import defaultdict, deque
from collections.abc import Callable
from datetime import datetime, timezone
from threading import Lock
from app.SOC.model import (
    ContainmentAction,
    IncidentRecord,
    SecurityEvent,
    ThreatSeverity,
)

SEVERITY_BASE_SCORE: dict[ThreatSeverity, int] = {
    ThreatSeverity.LOW: 10,
    ThreatSeverity.MEDIUM: 25,
    ThreatSeverity.HIGH: 50,
    ThreatSeverity.CRITICAL: 100,
}


class SOCResponder:
    """Engine korelasi ancaman runtime dan isolasi otomatis (self-defense)."""

    def __init__(
        self,
        window_seconds: int = 120,
        quarantine_threshold: int = 75,
        quarantine_duration_seconds: int = 600,
    ) -> None:
        self.window_seconds = window_seconds
        self.quarantine_threshold = quarantine_threshold
        self.quarantine_duration_seconds = quarantine_duration_seconds
        self._lock = Lock()
        self._actor_events: dict[str, deque[tuple[float, SecurityEvent]]] = defaultdict(deque)
        self._quarantined_actors: dict[str, float] = {}
        self._locked_channels: set[str] = set()
        self._incidents: deque[IncidentRecord] = deque(maxlen=200)
        self._recent_events: deque[SecurityEvent] = deque(maxlen=500)
        self._alert_hooks: list[Callable[[IncidentRecord], None]] = []

    def register_alert_hook(self, hook: Callable[[IncidentRecord], None]) -> None:
        with self._lock:
            self._alert_hooks.append(hook)

    def ingest(self, event: SecurityEvent) -> IncidentRecord | None:
        """Terima event keamanan, hitung akumulasi skor dalam sliding window, dan terapkan containment."""
        now = time.monotonic()
        effective_score = max(event.risk_score, SEVERITY_BASE_SCORE[event.severity])
        event.risk_score = effective_score

        with self._lock:
            self._recent_events.append(event)
            bucket = self._actor_events[event.actor_id]
            bucket.append((now, event))

            # Buang event di luar jendela waktu (sliding window)
            cutoff = now - self.window_seconds
            while bucket and bucket[0][0] < cutoff:
                bucket.popleft()

            total_score = sum(item[1].risk_score for item in bucket)

            if event.severity == ThreatSeverity.CRITICAL and event.event_type == "secret_exfiltration":
                self._locked_channels.add(event.channel)
                return self._record_incident(
                    event=event,
                    total_score=total_score,
                    trigger_events=[item[1].event_type for item in bucket],
                    action=ContainmentAction.LOCKDOWN_CHANNEL,
                    expires_at=None,
                )

            if total_score >= self.quarantine_threshold and event.actor_id != "system":
                expires_at = now + self.quarantine_duration_seconds
                self._quarantined_actors[event.actor_id] = expires_at
                return self._record_incident(
                    event=event,
                    total_score=total_score,
                    trigger_events=[item[1].event_type for item in bucket],
                    action=ContainmentAction.QUARANTINE_ACTOR,
                    expires_at=expires_at,
                )

        return None

    def _record_incident(
        self,
        event: SecurityEvent,
        total_score: int,
        trigger_events: list[str],
        action: ContainmentAction,
        expires_at: float | None,
    ) -> IncidentRecord:
        incident = IncidentRecord(
            incident_id=f"INC-{uuid.uuid4().hex[:8].upper()}",
            created_at=datetime.now(timezone.utc).isoformat(),
            actor_id=event.actor_id,
            channel=event.channel,
            total_risk_score=total_score,
            trigger_events=trigger_events,
            action_taken=action,
            expires_at=expires_at,
        )
        self._incidents.append(incident)
        for hook in list(self._alert_hooks):
            try:
                hook(incident)
            except Exception:
                pass
        return incident

    def is_actor_quarantined(self, actor_id: str) -> bool:
        now = time.monotonic()
        with self._lock:
            expires_at = self._quarantined_actors.get(actor_id)
            if expires_at is None:
                return False
            if now >= expires_at:
                del self._quarantined_actors[actor_id]
                return False
            return True

    def is_channel_locked(self, channel: str) -> bool:
        with self._lock:
            return channel in self._locked_channels

    def release_actor(self, actor_id: str) -> bool:
        with self._lock:
            return self._quarantined_actors.pop(actor_id, None) is not None

    def unlock_channel(self, channel: str) -> bool:
        with self._lock:
            if channel in self._locked_channels:
                self._locked_channels.remove(channel)
                return True
            return False

    def get_status_snapshot(self) -> dict:
        now = time.monotonic()
        with self._lock:
            active_quarantines = [
                {"actor_id": actor, "remaining_seconds": int(exp - now)}
                for actor, exp in list(self._quarantined_actors.items())
                if exp > now
            ]
            return {
                "active_quarantines": active_quarantines,
                "locked_channels": sorted(self._locked_channels),
                "total_incidents": len(self._incidents),
                "recent_incidents": [inc.model_dump() for inc in list(self._incidents)[-10:]],
                "recent_events_count": len(self._recent_events),
            }


soc_responder = SOCResponder()
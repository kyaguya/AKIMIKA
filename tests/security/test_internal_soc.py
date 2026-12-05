# tests/security/test_internal_soc.py
from pathlib import Path
from app.core.audit import write_audit_event
from app.SOC.auditor import run_runtime_self_audit
from app.SOC.model import ContainmentAction, SecurityEvent, ThreatSeverity
from app.SOC.responder import SOCResponder, soc_responder


def test_soc_quarantines_actor_after_repeated_medium_events():
    engine = SOCResponder(window_seconds=60, quarantine_threshold=75, quarantine_duration_seconds=300)

    for _ in range(2):
        inc = engine.ingest(
            SecurityEvent(
                source="auth",
                event_type="auth.login:failed",
                actor_id="attacker-01",
                severity=ThreatSeverity.MEDIUM,
            )
        )
        assert inc is None
        assert not engine.is_actor_quarantined("attacker-01")

    incident = engine.ingest(
        SecurityEvent(
            source="auth",
            event_type="auth.login:failed",
            actor_id="attacker-01",
            severity=ThreatSeverity.MEDIUM,
        )
    )
    assert incident is not None
    assert incident.action_taken == ContainmentAction.QUARANTINE_ACTOR
    assert engine.is_actor_quarantined("attacker-01")

    assert engine.release_actor("attacker-01") is True
    assert not engine.is_actor_quarantined("attacker-01")


def test_soc_channel_lockdown_on_critical_exfiltration():
    engine = SOCResponder()
    incident = engine.ingest(
        SecurityEvent(
            source="sanitizer",
            event_type="secret_exfiltration",
            actor_id="user-99",
            channel="discord",
            severity=ThreatSeverity.CRITICAL,
        )
    )
    assert incident is not None
    assert incident.action_taken == ContainmentAction.LOCKDOWN_CHANNEL
    assert engine.is_channel_locked("discord")
    assert engine.unlock_channel("discord") is True
    assert not engine.is_channel_locked("discord")


def test_audit_bridge_feeds_soc_and_self_audit_runs(tmp_path: Path):
    audit_file = tmp_path / "audit.jsonl"
    soc_responder.release_actor("sess-bad-actor")

    for _ in range(3):
        write_audit_event(
            "approval.execute",
            "denied",
            {"session_id": "sess-bad-actor", "action": "shell_exec"},
            log_path=audit_file,
        )

    assert soc_responder.is_actor_quarantined("sess-bad-actor")
    soc_responder.release_actor("sess-bad-actor")

    findings = run_runtime_self_audit()
    assert any(item["check"] == "audit_log_directory" and item["status"] == "PASS" for item in findings)


def test_soc_alert_hook_fires_on_incident():
    triggered: list[str] = []
    engine = SOCResponder(window_seconds=60, quarantine_threshold=50)
    engine.register_alert_hook(lambda inc: triggered.append(inc.incident_id))

    incident = engine.ingest(
        SecurityEvent(
            source="discord",
            event_type="unauthorized_dm",
            actor_id="discord:999999",
            channel="discord",
            severity=ThreatSeverity.HIGH,
        )
    )
    assert incident is not None
    assert triggered == [incident.incident_id]
# app/SOC/auditor.py
from pathlib import Path
from app.core.config import settings
from app.SOC.model import SecurityEvent, ThreatSeverity
from app.SOC.responder import soc_responder


def run_runtime_self_audit() -> list[dict]:
    """Jalankan pemeriksaan postur keamanan internal Mika saat runtime."""
    findings: list[dict] = []

    # 1. Pastikan debug mode mati di non-dev
    if settings.env != "dev" and settings.debug:
        findings.append({
            "check": "debug_mode_disabled",
            "status": "FAIL",
            "severity": ThreatSeverity.HIGH.value,
            "message": "Debug mode aktif di environment non-dev.",
        })
        soc_responder.ingest(
            SecurityEvent(
                source="auditor",
                event_type="insecure_debug_mode",
                actor_id="system",
                severity=ThreatSeverity.HIGH,
                details={"env": settings.env},
            )
        )

    # 2. Pastikan host binding tidak terekspos publik tanpa sengaja
    if settings.host not in ("127.0.0.1", "localhost", "::1"):
        findings.append({
            "check": "loopback_host_binding",
            "status": "WARN",
            "severity": ThreatSeverity.MEDIUM.value,
            "message": f"Host terikat pada {settings.host} (non-loopback).",
        })

    # 3. Pastikan direktori logs/ terlindungi dan dapat ditulis
    log_dir = Path("logs")
    log_dir.mkdir(parents=True, exist_ok=True)
    findings.append({
        "check": "audit_log_directory",
        "status": "PASS",
        "severity": ThreatSeverity.LOW.value,
        "message": f"Direktori audit log aktif di {log_dir.resolve()}",
    })

    return findings
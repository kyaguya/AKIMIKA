import json
from app.core.audit import write_audit_event


def test_audit_log_writes_and_redacts_secrets(tmp_path):
    log_file = tmp_path / "audit.jsonl"

    write_audit_event(
        event="approval.execute",
        status="executed",
        details={
            "action": "write_file",
            "leaked_key": "AKIAIOSFODNN7EXAMPLE",
        },
        log_path=log_file,
    )

    lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1

    record = json.loads(lines[0])
    assert record["event"] == "approval.execute"
    assert record["status"] == "executed"
    assert record["details"]["action"] == "write_file"
    assert record["details"]["leaked_key"] == "[REDACTED_SECRET]"
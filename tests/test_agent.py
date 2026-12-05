import json
import sqlite3
from app.core.agent import run_agent_turn
from app.db.connection import init_db


def test_agent_creates_approval_and_logs_training(tmp_path):
    db_path = tmp_path / "agent.db"
    init_db(db_path)

    def fake_llm(messages, provider="local", **kwargs):
        return json.dumps({
            "tool": "write_file",
            "params": {"path": "rencana.txt", "content": "Belajar LoRA fine-tuning"},
        })

    with sqlite3.connect(db_path) as conn:
        result = run_agent_turn(
            conn=conn,
            user_message="Tolong buatkan file rencana.txt",
            provider="teacher",
            collect_training=True,
            llm_fn=fake_llm,
        )

        assert result["type"] == "approval_required"
        assert result["action"] == "write_file"

        row = conn.execute("SELECT status, action FROM approvals WHERE id = ?", (result["approval_id"],)).fetchone()
        assert row == ("pending", "write_file")
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _row_to_dict(cursor: sqlite3.Cursor, row: Any) -> dict[str, Any]:
    if isinstance(row, dict):
        return row
    if hasattr(row, "keys"):
        return dict(row)
    cols = [col[0] for col in (cursor.description or [])]
    return dict(zip(cols, row))


# ============================================================
# TASKS (TUGAS KULIAH RKS & HARIAN)
# ============================================================

def create_task(
    conn: sqlite3.Connection,
    user_id: str,
    title: str,
    description: str | None = None,
    course: str | None = None,
    priority: str = "normal",
    due_at: str | None = None,
) -> dict[str, Any]:
    clean_title = " ".join(title.strip().split())[:200]
    if not clean_title:
        raise ValueError("Judul tugas tidak boleh kosong.")
    if priority not in ("low", "normal", "high", "urgent"):
        raise ValueError("Prioritas harus low, normal, high, atau urgent.")

    task_id = str(uuid.uuid4())
    now = _now_iso()
    clean_desc = description.strip()[:1000] if description else None
    clean_course = " ".join(course.strip().split())[:80] if course else None
    clean_due = due_at.strip() if due_at and due_at.strip() else None

    conn.execute(
        """INSERT INTO tasks (id, user_id, title, description, course, priority, status, due_at, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)""",
        (task_id, str(user_id), clean_title, clean_desc, clean_course, priority, clean_due, now, now),
    )
    conn.commit()
    return {
        "id": task_id,
        "user_id": str(user_id),
        "title": clean_title,
        "description": clean_desc,
        "course": clean_course,
        "priority": priority,
        "status": "pending",
        "due_at": clean_due,
        "created_at": now,
        "updated_at": now,
    }


def list_tasks(
    conn: sqlite3.Connection,
    user_id: str,
    status: str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    if status:
        cur = conn.execute(
            """SELECT id, user_id, title, description, course, priority, status, due_at, created_at, updated_at
               FROM tasks
               WHERE user_id = ? AND status = ?
               ORDER BY CASE WHEN due_at IS NULL THEN 1 ELSE 0 END, due_at ASC, created_at DESC
               LIMIT ?""",
            (str(user_id), status, limit),
        )
    else:
        cur = conn.execute(
            """SELECT id, user_id, title, description, course, priority, status, due_at, created_at, updated_at
               FROM tasks
               WHERE user_id = ?
               ORDER BY CASE status WHEN 'done' THEN 1 WHEN 'cancelled' THEN 2 ELSE 0 END,
                        CASE WHEN due_at IS NULL THEN 1 ELSE 0 END, due_at ASC, created_at DESC
               LIMIT ?""",
            (str(user_id), limit),
        )
    return [_row_to_dict(cur, r) for r in cur.fetchall()]


def update_task_status(
    conn: sqlite3.Connection,
    user_id: str,
    task_id: str,
    status: str,
) -> dict[str, Any] | None:
    if status not in ("pending", "in_progress", "done", "cancelled"):
        raise ValueError("Status tugas tidak valid.")
    now = _now_iso()
    cur = conn.execute(
        """UPDATE tasks SET status = ?, updated_at = ?
           WHERE id = ? AND user_id = ?""",
        (status, now, task_id, str(user_id)),
    )
    conn.commit()
    if cur.rowcount == 0:
        return None
    row_cur = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,))
    row = row_cur.fetchone()
    return _row_to_dict(row_cur, row) if row else None


def delete_task(conn: sqlite3.Connection, user_id: str, task_id: str) -> bool:
    cur = conn.execute(
        "DELETE FROM tasks WHERE id = ? AND user_id = ?",
        (task_id, str(user_id)),
    )
    conn.commit()
    return cur.rowcount > 0


# ============================================================
# FINANCE (TABUNGAN GAJI F&B & PENGELUARAN HARIAN)
# ============================================================

def record_transaction(
    conn: sqlite3.Connection,
    user_id: str,
    transaction_type: str,
    amount: int,
    category: str = "Umum",
    note: str | None = None,
    occurred_at: str | None = None,
) -> dict[str, Any]:
    if transaction_type not in ("income", "expense"):
        raise ValueError("Jenis transaksi harus 'income' atau 'expense'.")
    if not isinstance(amount, int) or amount <= 0:
        raise ValueError("Nominal rupiah harus bilangan bulat lebih dari 0.")

    tx_id = str(uuid.uuid4())
    now = _now_iso()
    when = occurred_at.strip() if occurred_at and occurred_at.strip() else now
    clean_cat = " ".join((category or "Umum").strip().split())[:50] or "Umum"
    clean_note = note.strip()[:300] if note else None

    conn.execute(
        """INSERT INTO finance_transactions (id, user_id, transaction_type, amount, category, note, occurred_at, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (tx_id, str(user_id), transaction_type, amount, clean_cat, clean_note, when, now),
    )
    conn.commit()
    return {
        "id": tx_id,
        "user_id": str(user_id),
        "transaction_type": transaction_type,
        "amount": amount,
        "category": clean_cat,
        "note": clean_note,
        "occurred_at": when,
        "created_at": now,
    }


def get_finance_summary(conn: sqlite3.Connection, user_id: str, limit: int = 50) -> dict[str, Any]:
    agg_cur = conn.execute(
        """SELECT
               COALESCE(SUM(CASE WHEN transaction_type = 'income' THEN amount ELSE 0 END), 0) AS total_income,
               COALESCE(SUM(CASE WHEN transaction_type = 'expense' THEN amount ELSE 0 END), 0) AS total_expense
           FROM finance_transactions
           WHERE user_id = ?""",
        (str(user_id),),
    )
    agg = _row_to_dict(agg_cur, agg_cur.fetchone())
    total_income = int(agg.get("total_income") or 0)
    total_expense = int(agg.get("total_expense") or 0)

    tx_cur = conn.execute(
        """SELECT id, user_id, transaction_type, amount, category, note, occurred_at, created_at
           FROM finance_transactions
           WHERE user_id = ?
           ORDER BY occurred_at DESC, created_at DESC
           LIMIT ?""",
        (str(user_id), limit),
    )
    transactions = [_row_to_dict(tx_cur, r) for r in tx_cur.fetchall()]

    return {
        "balance": total_income - total_expense,
        "total_income": total_income,
        "total_expense": total_expense,
        "transactions": transactions,
    }


def delete_transaction(conn: sqlite3.Connection, user_id: str, tx_id: str) -> bool:
    cur = conn.execute(
        "DELETE FROM finance_transactions WHERE id = ? AND user_id = ?",
        (tx_id, str(user_id)),
    )
    conn.commit()
    return cur.rowcount > 0


def build_tracker_context_snapshot(conn: sqlite3.Connection, user_id: str) -> str:
    """Ringkasan pasif tugas aktif & saldo keuangan untuk disuntikkan ke konteks LLM."""
    check = conn.execute(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('tasks', 'finance_transactions')"
    ).fetchone()
    if not check or check[0] < 2:
        return ""

    active_tasks = list_tasks(conn, user_id=user_id, status="pending", limit=8)
    fin = get_finance_summary(conn, user_id=user_id, limit=5)

    lines = [f"Saldo tabungan saat ini: Rp {fin['balance']:,} (Masuk: Rp {fin['total_income']:,} | Keluar: Rp {fin['total_expense']:,})"]
    if active_tasks:
        lines.append("Tugas aktif / pending:")
        for t in active_tasks:
            due = f" [Deadline: {t['due_at']}]" if t.get("due_at") else ""
            course = f" ({t['course']})" if t.get("course") else ""
            lines.append(f"- [{t['priority'].upper()}] {t['title']}{course}{due}")
    else:
        lines.append("Tugas aktif / pending: (Tidak ada)")
    return "\n".join(lines)

def generate_daily_briefing(conn: sqlite3.Connection, user_id: str) -> dict[str, Any]:
    """Susun ringkasan harian (briefing) dari tugas aktif & mutasi keuangan."""
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()

    all_pending = list_tasks(conn, user_id=user_id, status="pending", limit=50)
    in_progress = list_tasks(conn, user_id=user_id, status="in_progress", limit=50)
    active_tasks = in_progress + all_pending

    overdue: list[dict[str, Any]] = []
    upcoming: list[dict[str, Any]] = []
    unscheduled: list[dict[str, Any]] = []

    for t in active_tasks:
        due_raw = t.get("due_at")
        if not due_raw:
            unscheduled.append(t)
            continue
        try:
            due_dt = datetime.fromisoformat(due_raw.replace("Z", "+00:00"))
            if due_dt.tzinfo is None:
                due_dt = due_dt.replace(tzinfo=timezone.utc)
            if due_dt < now:
                overdue.append(t)
            else:
                upcoming.append(t)
        except ValueError:
            unscheduled.append(t)

    fin = get_finance_summary(conn, user_id=user_id, limit=5)

    lines = [f"### Daily Briefing ({now.strftime('%d %b %Y')})"]
    lines.append(
        f"- **Saldo Tabungan:** Rp {fin['balance']:,} "
        f"(Masuk: Rp {fin['total_income']:,} · Keluar: Rp {fin['total_expense']:,})"
    )
    lines.append(f"- **Tugas Aktif:** {len(active_tasks)} tugas ({len(overdue)} overdue, {len(upcoming)} terjadwal)")

    if overdue:
        lines.append("\n**Perlu Segera Diselesaikan (Overdue):**")
        for t in overdue[:5]:
            course = f" [{t['course']}]" if t.get("course") else ""
            lines.append(f"  - {t['title']}{course} (Deadline: {t['due_at']})")

    if upcoming:
        lines.append("\n**Deadline Terdekat:**")
        for t in upcoming[:5]:
            course = f" [{t['course']}]" if t.get("course") else ""
            lines.append(f"  - {t['title']}{course} (Deadline: {t['due_at']})")

    if not active_tasks:
        lines.append("\nSemua tugas sudah beres. Kamu bebas fokus eksplorasi atau istirahat.")

    return {
        "generated_at": now_iso,
        "summary_markdown": "\n".join(lines),
        "counts": {
            "active_tasks": len(active_tasks),
            "overdue": len(overdue),
            "upcoming": len(upcoming),
        },
        "finance": {
            "balance": fin["balance"],
            "total_income": fin["total_income"],
            "total_expense": fin["total_expense"],
        },
    }

def generate_daily_briefing(conn: sqlite3.Connection, user_id: str) -> dict[str, Any]:
    """Susun ringkasan harian (briefing) dari tugas aktif & mutasi keuangan."""
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()

    all_pending = list_tasks(conn, user_id=user_id, status="pending", limit=50)
    in_progress = list_tasks(conn, user_id=user_id, status="in_progress", limit=50)
    active_tasks = in_progress + all_pending

    overdue: list[dict[str, Any]] = []
    upcoming: list[dict[str, Any]] = []
    unscheduled: list[dict[str, Any]] = []

    for t in active_tasks:
        due_raw = t.get("due_at")
        if not due_raw:
            unscheduled.append(t)
            continue
        try:
            due_dt = datetime.fromisoformat(due_raw.replace("Z", "+00:00"))
            if due_dt.tzinfo is None:
                due_dt = due_dt.replace(tzinfo=timezone.utc)
            if due_dt < now:
                overdue.append(t)
            else:
                upcoming.append(t)
        except ValueError:
            unscheduled.append(t)

    fin = get_finance_summary(conn, user_id=user_id, limit=5)

    lines = [f"### Daily Briefing ({now.strftime('%d %b %Y')})"]
    lines.append(
        f"- **Saldo Tabungan:** Rp {fin['balance']:,} "
        f"(Masuk: Rp {fin['total_income']:,} · Keluar: Rp {fin['total_expense']:,})"
    )
    lines.append(f"- **Tugas Aktif:** {len(active_tasks)} tugas ({len(overdue)} overdue, {len(upcoming)} terjadwal)")

    if overdue:
        lines.append("\n**Perlu Segera Diselesaikan (Overdue):**")
        for t in overdue[:5]:
            course = f" [{t['course']}]" if t.get("course") else ""
            lines.append(f"  - {t['title']}{course} (Deadline: {t['due_at']})")

    if upcoming:
        lines.append("\n**Deadline Terdekat:**")
        for t in upcoming[:5]:
            course = f" [{t['course']}]" if t.get("course") else ""
            lines.append(f"  - {t['title']}{course} (Deadline: {t['due_at']})")

    if not active_tasks:
        lines.append("\nSemua tugas sudah beres. Kamu bebas fokus eksplorasi atau istirahat.")

    return {
        "generated_at": now_iso,
        "summary_markdown": "\n".join(lines),
        "counts": {
            "active_tasks": len(active_tasks),
            "overdue": len(overdue),
            "upcoming": len(upcoming),
        },
        "finance": {
            "balance": fin["balance"],
            "total_income": fin["total_income"],
            "total_expense": fin["total_expense"],
        },
    }

import io
import re
import sqlite3
from typing import Any
from app.core.agent import run_agent_turn
from app.core.tracker import generate_daily_briefing, get_finance_summary, list_tasks
from app.core.tracker import record_transaction, create_task


def _try_quick_tracker_action(conn: sqlite3.Connection, user_id: str, message: str) -> dict[str, Any] | None:
    """Tangkap perintah cepat catat transaksi / tugas dari chat atau Discord."""
    text = message.strip()
    lower = text.lower()

    # Contoh: "catat pengeluaran makan 25000" atau "catat pemasukan gaji f&b 350000"
    m_fin = re.search(
        r"catat\s+(pengeluaran|pemasukan|keluar|masuk)\s+([a-zA-Z0-9 &_-]+?)\s+(\d[\d.,]*)",
        lower,
    )
    if m_fin:
        kind_raw, cat_raw, amt_raw = m_fin.groups()
        tx_type = "income" if kind_raw in ("pemasukan", "masuk") else "expense"
        amount = int(re.sub(r"[^\d]", "", amt_raw) or "0")
        if amount > 0:
            category = cat_raw.strip().title()
            record_transaction(
                conn,
                user_id=user_id,
                transaction_type=tx_type,
                amount=amount,
                category=category,
                note="Via chat/Discord",
            )
            fin = get_finance_summary(conn, user_id=user_id, limit=4)
            label = "pemasukan" if tx_type == "income" else "pengeluaran"
            spoken = f"Oke, {label} {category} sebesar {amount:,} rupiah sudah kucatat. Saldo bersihmu sekarang {fin['balance']:,} rupiah."
            return {
                "type": "stage_card",
                "gesture": "present_hand",
                "spoken_text": spoken,
                "reply": spoken,
                "card": {
                    "kind": "finance",
                    "title": "Transaksi Dicatat",
                    "subtitle": f"{category} ({label.title()})",
                    "metrics": [
                        {"label": "Nominal", "value": f"Rp {amount:,}", "tone": "pos" if tx_type == "income" else "neg"},
                        {"label": "Saldo Baru", "value": f"Rp {fin['balance']:,}", "tone": "accent"},
                    ],
                    "items": [
                        f"{'+' if tx['transaction_type'] == 'income' else '-'} Rp {tx['amount']:,} · {tx['category']}"
                        for tx in fin["transactions"][:3]
                    ],
                },
            }

    # Contoh: "tambah tugas RKS: Laporan Firewall" atau "tambah tugas Belajar Python"
    m_task = re.match(r"^(?:tambah|buat)\s+tugas\s+(?:([a-zA-Z0-9_-]{2,15})\s*:\s*)?(.+)$", text, re.I)
    if m_task:
        course_raw, title_raw = m_task.groups()
        title = title_raw.strip()
        course = course_raw.strip().upper() if course_raw else None
        create_task(conn, user_id=user_id, title=title, course=course, priority="normal")
        spoken = f"Siap, tugas baru '{title}' sudah masuk ke daftar."
        return {
            "type": "stage_card",
            "gesture": "present_hand",
            "spoken_text": spoken,
            "reply": spoken,
            "card": {
                "kind": "tasks",
                "title": "Tugas Baru Ditambahkan",
                "subtitle": course or "General Task",
                "metrics": [{"label": "Status", "value": "Pending", "tone": "accent"}],
                "items": [f"[NORMAL] {title}" + (f" ({course})" if course else "")],
            },
        }

    return None

VOICE_MAP = {
    "id": "id-ID-GadisNeural",
    "en": "en-US-JennyNeural",
    "ja": "ja-JP-NanamiNeural",
    "ko": "ko-KR-SunHiNeural",
    "zh": "zh-CN-XiaoxiaoNeural",
}
DEFAULT_VOICE = VOICE_MAP["id"]


def detect_voice(text: str, lang: str = "auto") -> str:
    """Pilih voice TTS berdasarkan pilihan user atau deteksi aksara & kata."""
    if lang and lang != "auto" and lang in VOICE_MAP:
        return VOICE_MAP[lang]

    if re.search(r"[\u3040-\u30ff]", text):
        return VOICE_MAP["ja"]
    if re.search(r"[\uac00-\ud7af]", text):
        return VOICE_MAP["ko"]
    if re.search(r"[\u4e00-\u9fff]", text):
        return VOICE_MAP["zh"]

    en_hits = len(re.findall(r"\b(the|is|are|you|your|here|what|how|for|with|this|that)\b", text, re.I))
    id_hits = len(re.findall(r"\b(yang|ini|itu|kamu|aku|dan|dengan|untuk|keuangan|tugas|halo)\b", text, re.I))
    return VOICE_MAP["en"] if en_hits > id_hits else VOICE_MAP["id"]


def _strip_markdown_for_speech(text: str) -> str:
    clean = re.sub(r"```[\s\S]*?```", " ", text)
    clean = re.sub(r"`([^`]+)`", r"\1", clean)
    clean = re.sub(r"[#*_~>\[\]]+", " ", clean)
    clean = re.sub(r"\s+", " ", clean).strip()
    return clean[:600]


async def synthesize_speech_mp3(text: str, voice: str | None = None, lang: str = "auto") -> bytes:
    import edge_tts

    speech_text = _strip_markdown_for_speech(text) or "Halo, ada yang bisa kubantu?"
    chosen_voice = voice if (voice and voice != "auto") else detect_voice(speech_text, lang)

    communicate = edge_tts.Communicate(speech_text, voice=chosen_voice, rate="+4%", pitch="+2Hz")
    buf = io.BytesIO()
    async for chunk in communicate.stream():
        if chunk["type"] == "audio":
            buf.write(chunk["data"])
    return buf.getvalue()


def build_stage_response(
    conn: sqlite3.Connection,
    user_id: str,
    message: str,
    conversation_id: str | None = None,
    provider: str = "local",
    mode: str = "manual",
    collect_training: bool = False,
    allow_teacher_context: bool = False,
) -> dict[str, Any]:
    quick = _try_quick_tracker_action(conn, user_id=user_id, message=message)
    if quick:
        quick['conversation_id'] = conversation_id
        return quick

    lower = message.lower()

    if any(k in lower for k in ("keuangan", "tabungan", "saldo", "gaji", "pengeluaran", "uang", "finance", "balance")):
        fin = get_finance_summary(conn, user_id=user_id, limit=5)
        spoken = (
            f"Ini tentang laporan keuanganmu. Saldo tabungan bersihmu sekarang "
            f"{fin['balance']:,} rupiah, dengan total pemasukan {fin['total_income']:,} rupiah "
            f"dan pengeluaran {fin['total_expense']:,} rupiah."
        )
        return {
            "type": "stage_card",
            "gesture": "present_hand",
            "spoken_text": spoken,
            "reply": spoken,
            "conversation_id": conversation_id,
            "card": {
                "kind": "finance",
                "title": "Laporan Keuanganmu",
                "subtitle": "F&B Salary & Daily Budget",
                "metrics": [
                    {"label": "Saldo Bersih", "value": f"Rp {fin['balance']:,}", "tone": "accent"},
                    {"label": "Pemasukan", "value": f"Rp {fin['total_income']:,}", "tone": "pos"},
                    {"label": "Pengeluaran", "value": f"Rp {fin['total_expense']:,}", "tone": "neg"},
                ],
                "items": [
                    f"{'+' if tx['transaction_type'] == 'income' else '-'} Rp {tx['amount']:,} · {tx['category']}"
                    for tx in fin["transactions"][:4]
                ],
            },
        }

    if any(k in lower for k in ("tugas", "deadline", "rks", "kuliah", "briefing", "jadwal", "tasks")):
        brief = generate_daily_briefing(conn, user_id=user_id)
        active_tasks = list_tasks(conn, user_id=user_id, status="pending", limit=5)
        counts = brief["counts"]
        if active_tasks:
            first_title = active_tasks[0]["title"]
            spoken = (
                f"Ini daftar tugasmu saat ini. Ada {counts['active_tasks']} tugas aktif, "
                f"dan yang paling prioritas adalah {first_title}."
            )
        else:
            spoken = "Semua tugas kuliahmu sudah beres. Belum ada deadline baru yang menunggu."

        return {
            "type": "stage_card",
            "gesture": "present_hand",
            "spoken_text": spoken,
            "reply": brief["summary_markdown"],
            "conversation_id": conversation_id,
            "card": {
                "kind": "tasks",
                "title": "Tugas & Deadline",
                "subtitle": f"{counts['active_tasks']} Aktif · {counts['overdue']} Overdue",
                "metrics": [
                    {"label": "Tugas Aktif", "value": str(counts["active_tasks"]), "tone": "accent"},
                    {"label": "Overdue", "value": str(counts["overdue"]), "tone": "neg" if counts["overdue"] else "pos"},
                    {"label": "Terjadwal", "value": str(counts["upcoming"]), "tone": "pos"},
                ],
                "items": [
                    f"[{t['priority'].upper()}] {t['title']}" + (f" ({t['course']})" if t.get("course") else "")
                    for t in active_tasks[:4]
                ] or ["Tidak ada tugas pending"],
            },
        }

    result = run_agent_turn(
        conn=conn,
        user_id=user_id,
        user_message=message,
        conversation_id=conversation_id,
        provider=provider,
        mode=mode,
        collect_training=collect_training,
        allow_teacher_context=allow_teacher_context,
    )
    reply_text = result.get("reply") or "Aku sudah menyiapkan tindakan yang perlu izinmu."
    return {
        **result,
        "gesture": "present_hand" if result.get("type") == "approval_required" else "talk",
        "spoken_text": _strip_markdown_for_speech(reply_text),
        "card": None,
    }






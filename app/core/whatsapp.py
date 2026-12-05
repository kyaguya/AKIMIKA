import json
import os
import random
import sqlite3
from typing import Any
from urllib import request as urllib_request
from app.core.audit import write_audit_event
from app.core.sanitizer.sanitizer import scan_text
from app.core.tracker import generate_daily_briefing, get_finance_summary, list_tasks
from app.core.voice import build_stage_response
from app.SOC.model import SecurityEvent, ThreatSeverity
from app.SOC.responder import soc_responder

WA_BRIDGE_URL = os.getenv("MIKA_WA_BRIDGE_URL", "http://127.0.0.1:3100")
WA_BRIDGE_TOKEN = os.getenv("MIKA_WA_BRIDGE_TOKEN", "mika-local-wa-secret-token")
WA_OWNER_JID = os.getenv("MIKA_WA_OWNER_JID", "")


def send_whatsapp_message(text: str, to_jid: str | None = None) -> dict[str, Any]:
    """Kirim pesan teks ke layanan lokal Node.js wa-bridge setelah lolos pemeriksaan SOC."""
    if soc_responder.is_channel_locked("whatsapp"):
        raise RuntimeError("Channel WhatsApp sedang dalam mode lockdown oleh Mika SOC.")

    if not scan_text(text).is_clean:
        soc_responder.ingest(
            SecurityEvent(
                source="whatsapp_outbound",
                event_type="secret_exfiltration",
                actor_id="system",
                channel="whatsapp",
                severity=ThreatSeverity.CRITICAL,
                details={"reason": "outbound_secret_detected"},
            )
        )
        raise ValueError("Pengiriman diblokir oleh Mika SOC karena terdeteksi potensi kebocoran secret.")

    target = (to_jid or WA_OWNER_JID).strip()
    if not target:
        raise ValueError("Nomor/JID WhatsApp tujuan belum diatur (MIKA_WA_OWNER_JID).")

    payload = json.dumps({"to": target, "text": text}).encode("utf-8")
    req = urllib_request.Request(
        f"{WA_BRIDGE_URL.rstrip('/')}/send",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "X-Bridge-Token": WA_BRIDGE_TOKEN,
        },
        method="POST",
    )
    try:
        with urllib_request.urlopen(req, timeout=8) as resp:
            raw = resp.read().decode("utf-8")
            data = json.loads(raw) if raw else {"ok": True}
            write_audit_event("channel.whatsapp_out", "sent", {"to": target[:12] + "***"})
            return data
    except Exception as exc:
        raise RuntimeError(f"WA Bridge belum aktif atau gagal dihubungi: {exc}") from exc


def format_card_for_whatsapp(card: dict[str, Any]) -> str:
    """Ubah kartu laporan dari stage Mika menjadi pesan WhatsApp yang rapi."""
    title = card.get("title") or "Laporan Mika"
    subtitle = card.get("subtitle") or ""
    lines = [f"*{title}*", f"_{subtitle}_" if subtitle else "", ""]
    for m in card.get("metrics") or []:
        lines.append(f"• {m.get('label')}: *{m.get('value')}*")
    items = card.get("items") or []
    if items:
        lines.append("")
        lines.append("Detail terbaru:")
        for item in items:
            lines.append(f"- {item}")
    return "\n".join(line for line in lines if line is not None).strip()


def compose_proactive_message(conn: sqlite3.Connection, user_id: str = "default_user") -> str:
    """Susun pesan sapaan / pengingat proaktif Mika berdasarkan tugas & tabungan."""
    generate_daily_briefing(conn, user_id=user_id)
    fin = get_finance_summary(conn, user_id=user_id, limit=3)
    tasks = list_tasks(conn, user_id=user_id, status="pending", limit=3)

    openers = [
        "Halo! Mika mampir sebentar nih 👀",
        "Pssst, lagi sibuk nggak? Mika mau laporan cepat~",
        "Hey! Jangan lupa minum air putih dulu ya. Nih update dari Mika:",
    ]
    lines = [random.choice(openers), ""]
    lines.append(f"💰 Saldo tabunganmu sekarang: *Rp {fin['balance']:,}*")
    if tasks:
        top = tasks[0]
        due_txt = f" (deadline: {top['due_at']})" if top.get("due_at") else ""
        lines.append(f"📌 Tugas prioritas: *{top['title']}*{due_txt}")
    else:
        lines.append("✅ Semua tugas kuliahmu lagi bersih, mantap!")
    return "\n".join(lines)


def handle_incoming_whatsapp(
    conn: sqlite3.Connection,
    sender_jid: str,
    text: str,
    user_id: str = "default_user",
) -> str:
    """Proses pesan masuk dari WhatsApp melalui otak Mika dengan penjagaan SOC."""
    actor_id = f"wa:{sender_jid}"

    if soc_responder.is_channel_locked("whatsapp") or soc_responder.is_actor_quarantined(actor_id):
        return "🛡️ Channel WhatsApp sedang dibatasi sementara oleh Mika SOC."

    if WA_OWNER_JID and sender_jid.strip() != WA_OWNER_JID.strip():
        write_audit_event(
            "channel.whatsapp_in",
            "denied",
            {"user_id": actor_id, "channel": "whatsapp"},
        )
        return "Akses ditolak."

    write_audit_event("channel.whatsapp_in", "received", {"from": sender_jid[:12] + "***"})
    res = build_stage_response(
        conn=conn,
        user_id=user_id,
        message=text,
        conversation_id=f"wa-{sender_jid}",
        provider="local",
        mode="manual",
    )
    reply_text = (
        format_card_for_whatsapp(res["card"])
        if res.get("card")
        else (res.get("reply") or res.get("spoken_text") or "Siap, pesanmu sudah diterima Mika!")
    )

    if not scan_text(reply_text).is_clean:
        soc_responder.ingest(
            SecurityEvent(
                source="whatsapp_outbound",
                event_type="secret_exfiltration",
                actor_id=actor_id,
                channel="whatsapp",
                severity=ThreatSeverity.CRITICAL,
                details={"reason": "outbound_secret_detected"},
            )
        )
        return "🛡️ Respons diblokir otomatis oleh Mika SOC karena terdeteksi potensi kebocoran kredensial."

    return reply_text
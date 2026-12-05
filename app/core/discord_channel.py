from dotenv import load_dotenv
load_dotenv()

import asyncio
import os
import random
from datetime import datetime, timedelta, timezone
from typing import Any
import discord
from app.core.audit import write_audit_event
from app.core.sanitizer.sanitizer import scan_text
from app.core.tracker import get_finance_summary, list_tasks
from app.core.voice import build_stage_response
from app.db.connection import connect_db
from app.SOC.model import IncidentRecord, SecurityEvent, ThreatSeverity
from app.SOC.responder import soc_responder

DISCORD_BOT_TOKEN = os.getenv("MIKA_DISCORD_TOKEN", "").strip()
DISCORD_CHANNEL_ID = int(os.getenv("MIKA_DISCORD_CHANNEL_ID", "0") or "0")
DISCORD_OWNER_ID = int(os.getenv("MIKA_DISCORD_OWNER_ID", "0") or "0")

_client: discord.Client | None = None
_bot_task: asyncio.Task | None = None
_scheduler_task: asyncio.Task | None = None
WIB = timezone(timedelta(hours=7))


def _is_quiet_hours() -> bool:
    now_wib = datetime.now(WIB)
    minutes = now_wib.hour * 60 + now_wib.minute
    # Quiet hours: 22:30 (1350) s.d. 06:30 (390) WIB
    return minutes >= 1350 or minutes < 390


async def _proactive_loop(interval_seconds: int = 10800) -> None:
    """Loop latar belakang agar Mika menyapa/mengingatkan tiap ~3 jam di luar jam tidur."""
    await asyncio.sleep(60)
    while True:
        try:
            if _client and _client.is_ready() and DISCORD_CHANNEL_ID and not _is_quiet_hours():
                await send_discord_nudge()
        except Exception:
            pass
        await asyncio.sleep(interval_seconds)


def build_discord_embed(card: dict[str, Any]) -> discord.Embed:
    """Ubah kartu laporan dari stage Mika menjadi Discord Embed."""
    kind = card.get("kind", "")
    color = 0x34D399 if kind == "finance" else 0x38BDF8
    embed = discord.Embed(
        title=card.get("title") or "Laporan Mika",
        description=card.get("subtitle") or "",
        color=color,
    )
    for m in card.get("metrics") or []:
        embed.add_field(name=m.get("label", "-"), value=f"**{m.get('value', '-')}**", inline=True)
    items = card.get("items") or []
    if items:
        embed.add_field(name="Detail Terbaru", value="\n".join(f"• {i}" for i in items), inline=False)
    embed.set_footer(text="Mika Personal Companion")
    return embed


async def send_discord_notification(
    text: str | None = None,
    card: dict[str, Any] | None = None,
    channel_id: int | None = None,
) -> dict[str, Any]:
    """Kirim pesan atau Embed laporan ke channel Discord pribadimu."""
    if not _client or not _client.is_ready():
        raise RuntimeError("Bot Discord Mika belum aktif. Pastikan MIKA_DISCORD_TOKEN sudah diisi.")
    target_id = channel_id or DISCORD_CHANNEL_ID
    if not target_id:
        raise ValueError("MIKA_DISCORD_CHANNEL_ID belum diatur.")

    channel = _client.get_channel(target_id) or await _client.fetch_channel(target_id)
    embed = build_discord_embed(card) if card else None
    await channel.send(content=text or None, embed=embed)
    write_audit_event("channel.discord_out", "sent", {"channel_id": str(target_id)})
    return {"sent": True, "channel_id": str(target_id)}


async def send_discord_nudge(user_id: str = "default_user") -> dict[str, Any]:
    """Kirim sapaan proaktif ('Mika iseng') ke Discord."""
    conn = connect_db()
    try:
        fin = get_finance_summary(conn, user_id=user_id, limit=3)
        tasks = list_tasks(conn, user_id=user_id, status="pending", limit=3)
    finally:
        conn.close()

    openers = [
        "Halo! Mika mampir sebentar di server nih 👀",
        "Pssst, lagi ngerjain tugas RKS atau habis shift F&B?",
        "Hey! Jangan lupa minum air putih dulu ya. Nih update singkat dari Mika:",
    ]
    lines = [random.choice(openers), f"💰 Saldo tabunganmu sekarang: **Rp {fin['balance']:,}**"]
    if tasks:
        lines.append(f"📌 Tugas prioritas: **{tasks[0]['title']}**")
    else:
        lines.append("✅ Semua tugas kuliahmu lagi bersih, mantap!")

    msg = "\n".join(lines)
    await send_discord_notification(text=msg)
    return {"sent": True, "message": msg}


def _create_discord_client() -> discord.Client:
    intents = discord.Intents.default()
    intents.message_content = True
    client = discord.Client(intents=intents)

    @client.event
    async def on_ready():
        write_audit_event("channel.discord", "connected", {"bot": str(client.user)})

    @client.event
    async def on_message(message: discord.Message):
        if message.author.bot:
            return

        actor_id = f"discord:{message.author.id}"

        # 1. Blokir jika channel Discord dalam mode lockdown atau pengirim dikarantina
        if soc_responder.is_channel_locked("discord") or soc_responder.is_actor_quarantined(actor_id):
            return

        # 2. Catat percobaan akses tidak sah dari non-owner ke SOC
        if not DISCORD_OWNER_ID or message.author.id != DISCORD_OWNER_ID:
            write_audit_event(
                "channel.discord_in",
                "denied",
                {"user_id": actor_id, "channel": "discord", "channel_id": str(message.channel.id)},
            )
            return

        if DISCORD_CHANNEL_ID and message.channel.id != DISCORD_CHANNEL_ID:
            return

        content = (message.content or "").strip()
        if not content:
            return

        async with message.channel.typing():
            conn = connect_db()
            try:
                res = build_stage_response(
                    conn=conn,
                    user_id="default_user",
                    message=content,
                    conversation_id=f"discord-{message.channel.id}",
                    provider="local",
                    allow_teacher_context=False,
                    mode="manual",
                )
            except Exception as exc:
                print(f"[Discord Agent Fallback] {exc}")
                res = {"reply": ""}
            finally:
                conn.close()

        if res.get("card"):
            await message.channel.send(
                content=res.get("spoken_text") or None,
                embed=build_discord_embed(res["card"]),
                allow_mentions=discord.AllowedMentions.none(),
            )
        else:
            reply_text = (res.get("reply") or "").strip()
            if not reply_text or "tidak dapat terhubung" in reply_text.lower():
                err_info = res.get("_err", "koneksi terputus sementara")
                reply_text = f"Duh, koneksi ke otak AI-ku lagi kesandung sebentar ({err_info[:80]}). Coba chat lagi ya!"

            if not scan_text(reply_text).is_clean:
                soc_responder.ingest(
                    SecurityEvent(
                        source="discord_outbound",
                        event_type="secret_exfiltration",
                        actor_id=actor_id,
                        channel="discord",
                        severity=ThreatSeverity.CRITICAL,
                        details={"reason": "outbound_secret_detected"},
                    )
                )
                await message.channel.send(
                    "🛡️ **[Mika SOC]** Respons diblokir otomatis karena terdeteksi potensi kebocoran kredensial."
                )
                return

            await message.channel.send(reply_text, allow_mentions=discord.AllowedMentions.none())

    return client


async def start_discord_bot() -> None:
    """Jalankan bot Discord di background jika token tersedia."""
    global _client, _bot_task, _scheduler_task
    if not DISCORD_BOT_TOKEN:
        return
    _client = _create_discord_client()
    _bot_task = asyncio.create_task(_client.start(DISCORD_BOT_TOKEN))
    _scheduler_task = asyncio.create_task(_proactive_loop())


async def stop_discord_bot() -> None:
    global _client, _bot_task, _scheduler_task
    if _scheduler_task and not _scheduler_task.done():
        _scheduler_task.cancel()
        _scheduler_task = None

    if _client is not None:
        client = _client
        _client = None
        try:
            if not client.is_closed():
                await client.close()
        except Exception:
            pass


async def send_soc_owner_alert(incident: IncidentRecord) -> None:
    """Kirim DM peringatan SOC ke DISCORD_OWNER_ID saat terjadi insiden kritikal/karantina."""
    if not _client or not _client.is_ready() or not DISCORD_OWNER_ID:
        return
    try:
        owner = _client.get_user(DISCORD_OWNER_ID) or await _client.fetch_user(DISCORD_OWNER_ID)
        embed = discord.Embed(
            title=f"🚨 Mika SOC Alert — {incident.incident_id}",
            description=f"Tindakan otomatis: **{incident.action_taken.value.upper()}**",
            color=0xEF4444,
        )
        embed.add_field(name="Actor", value=f"`{incident.actor_id}`", inline=True)
        embed.add_field(name="Channel", value=f"`{incident.channel}`", inline=True)
        embed.add_field(name="Risk Score", value=str(incident.total_risk_score), inline=True)
        embed.add_field(
            name="Trigger Events",
            value=", ".join(incident.trigger_events[-5:]) or "-",
            inline=False,
        )
        await owner.send(embed=embed)
    except Exception:
        pass


def _schedule_soc_alert(incident: IncidentRecord) -> None:
    try:
        loop = asyncio.get_running_loop()
        loop.create_task(send_soc_owner_alert(incident))
    except RuntimeError:
        pass


soc_responder.register_alert_hook(_schedule_soc_alert)
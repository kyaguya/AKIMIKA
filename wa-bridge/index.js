import express from "express";
import pino from "pino";
import qrcode from "qrcode-terminal";
import makeWASocket, {
  DisconnectReason,
  fetchLatestBaileysVersion,
  useMultiFileAuthState,
} from "@whiskeysockets/baileys";

const PORT = Number(process.env.WA_BRIDGE_PORT || 3100);
const BRIDGE_TOKEN = process.env.MIKA_WA_BRIDGE_TOKEN || "mika-local-wa-secret-token";
const MIKA_API_URL = process.env.MIKA_API_URL || "http://127.0.0.1:8000/api/v1/whatsapp/incoming";
const ALLOWED_JID = (process.env.MIKA_WA_OWNER_JID || "").trim();

let sock = null;
let isConnected = false;

async function startWhatsApp() {
  const { state, saveCreds } = await useMultiFileAuthState("./auth_info");
  const { version } = await fetchLatestBaileysVersion();

  sock = makeWASocket({
    version,
    auth: state,
    logger: pino({ level: "silent" }),
    browser: ["Mika Companion", "Chrome", "1.0.0"],
  });

  sock.ev.on("creds.update", saveCreds);

  sock.ev.on("connection.update", ({ connection, lastDisconnect, qr }) => {
    if (qr) {
      console.log("\n[Mika WA] Scan QR berikut dari WhatsApp (Linked Devices):");
      qrcode.generate(qr, { small: true });
    }
    if (connection === "open") {
      isConnected = true;
      console.log("[Mika WA] Terhubung ke WhatsApp!");
    } else if (connection === "close") {
      isConnected = false;
      const code = lastDisconnect?.error?.output?.statusCode;
      if (code !== DisconnectReason.loggedOut) {
        setTimeout(startWhatsApp, 3000);
      } else {
        console.log("[Mika WA] Logged out. Hapus folder wa-bridge/auth_info untuk scan ulang.");
      }
    }
  });

  sock.ev.on("messages.upsert", async ({ messages, type }) => {
    if (type !== "notify") return;
    for (const msg of messages) {
      if (!msg.message || msg.key.fromMe) continue;
      const remoteJid = msg.key.remoteJid || "";
      if (!remoteJid.endsWith("@s.whatsapp.net")) continue;
      if (ALLOWED_JID && remoteJid !== ALLOWED_JID) continue;

      const text =
        msg.message.conversation ||
        msg.message.extendedTextMessage?.text ||
        "";
      if (!text.trim()) continue;

      try {
        const res = await fetch(MIKA_API_URL, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Bridge-Token": BRIDGE_TOKEN,
          },
          body: JSON.stringify({ sender_jid: remoteJid, text }),
        });
        if (res.ok) {
          const data = await res.json();
          if (data?.reply) {
            await sock.sendMessage(remoteJid, { text: data.reply });
          }
        }
      } catch (err) {
        console.error("[Mika WA] Gagal meneruskan pesan ke FastAPI:", err.message);
      }
    }
  });
}

const app = express();
app.use(express.json());

app.post("/send", async (req, res) => {
  const token = req.header("X-Bridge-Token") || "";
  if (token !== BRIDGE_TOKEN) {
    return res.status(401).json({ detail: "Unauthorized bridge token" });
  }
  if (!sock || !isConnected) {
    return res.status(503).json({ detail: "WhatsApp belum terhubung." });
  }
  const { to, text } = req.body || {};
  if (!to || !text) {
    return res.status(400).json({ detail: "Parameter 'to' dan 'text' wajib diisi." });
  }
  const jid = to.includes("@") ? to : `${to.replace(/\D/g, "")}@s.whatsapp.net`;
  await sock.sendMessage(jid, { text });
  res.json({ ok: true, to: jid });
});

app.listen(PORT, "127.0.0.1", () => {
  console.log(`[Mika WA Bridge] Listening on http://127.0.0.1:${PORT}`);
  startWhatsApp();
});

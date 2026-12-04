import sqlite3
from datetime import datetime, timezone

confirm = input("Ketik 'UNLOCK' untuk mereset status lockout lokal: ").strip()
if confirm != "UNLOCK":
    print("Dibatalkan.")
    raise SystemExit(1)

conn = sqlite3.connect("memory.db")
now = datetime.now(timezone.utc).isoformat()
conn.execute(
    "INSERT INTO login_attempts (username, attempted_at, success) VALUES (?, ?, ?)",
    ("SYSTEM_CLI_UNLOCK", now, 1),
)
conn.commit()
conn.close()
print("Lockout berhasil di-reset dan tercatat di log audit.")
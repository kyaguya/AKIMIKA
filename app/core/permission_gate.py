import hashlib, json, uuid, sqlite3
from datetime import datetime, timedelta

def canonicalize_target(action: str, params: dict) -> str:
    # sort_keys=True memastikan {'a':1,'b':2} dan {'b':2,'a':1}
    # menghasilkan string JSON yang SAMA PERSIS
    canonical = json.dumps({"action": action, "params": params}, sort_keys=True)
    return hashlib.sha256(canonical.encode()).hexdigest()

def request_approval(conn: sqlite3.Connection, action: str, params: dict, ttl_seconds: int = 300) -> str:
    approval_id = str(uuid.uuid4())
    fingerprint = canonicalize_target(action, params)
    now = datetime.utcnow()
    expires = now + timedelta(seconds=ttl_seconds)
    conn.execute(
        """INSERT INTO approvals (id, action, target_fingerprint, status, created_at, expires_at)
           VALUES (?, ?, ?, 'pending', ?, ?)""",
        (approval_id, action, fingerprint, now.isoformat(), expires.isoformat()),
    )
    conn.commit()
    return approval_id

def consume_approval(conn: sqlite3.Connection, approval_id: str, action: str, params: dict) -> bool:
    fingerprint = canonicalize_target(action, params)
    now = datetime.utcnow().isoformat()

    # SATU statement UPDATE melakukan SEMUA pengecekan sekaligus:
    # status masih pending, fingerprint cocok, dan belum expired.
    # Ini yang membuatnya ATOMIC -- tidak ada celah waktu antara cek dan ubah.
    cursor = conn.execute(
        """UPDATE approvals
           SET status = 'consumed', consumed_at = ?
           WHERE id = ? AND status = 'pending'
             AND target_fingerprint = ? AND expires_at > ?""",
        (now, approval_id, fingerprint, now),
    )
    conn.commit()

    # rowcount == 1 berarti TEPAT SATU baris berhasil diubah oleh REQUEST INI.
    # Kalau request lain sudah lebih dulu mengonsumsinya, rowcount akan 0.
    return cursor.rowcount == 1

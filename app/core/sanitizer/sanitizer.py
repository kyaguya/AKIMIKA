from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import sqlite3
from pathlib import Path
from .entropy import shannon_entropy
from .patterns import SECRET_PATTERNS

ENTROPY_THRESHOLD = 4.5
MIN_LENGTH_FOR_ENTROPY_CHECK = 16


@dataclass
class SanitizeResult:
    is_clean: bool
    reasons: list[str] = field(default_factory=list)


def scan_text(text: str) -> SanitizeResult:
    try:
        if not isinstance(text, str):
            return SanitizeResult(is_clean=False, reasons=["invalid_input_type"])

        reasons = []
        # Sinyal 1: Cek pola bentuk secret yang sudah dikenal (Regex)
        for name, pattern in SECRET_PATTERNS.items():
            if pattern.search(text):
                reasons.append(f"pattern_match:{name}")

        # Sinyal 2: Cek tingkat keacakan string panjang (Shannon Entropy)
        if len(text) >= MIN_LENGTH_FOR_ENTROPY_CHECK:
            if shannon_entropy(text) >= ENTROPY_THRESHOLD:
                reasons.append("high_entropy")

        return SanitizeResult(is_clean=(len(reasons) == 0), reasons=reasons)
    except Exception:
        # FAIL-CLOSED: Jika terjadi bug atau error tak terduga, wajib ditolak
        return SanitizeResult(is_clean=False, reasons=["internal_error"])


def log_sanitizer_event(audit_log_path: str | Path, field_name: str, result: SanitizeResult) -> None:
    """Catat metadata penolakan ke JSON Lines tanpa pernah menyimpan isi teks asli."""
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "field": field_name,
        "reasons": result.reasons,
    }
    log_file = Path(audit_log_path)
    log_file.parent.mkdir(parents=True, exist_ok=True)
    with log_file.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")


def safe_insert(
    conn: sqlite3.Connection,
    table: str,
    row: dict,
    text_fields: list[str],
    audit_log_path: str | Path = "logs/audit.jsonl",
) -> bool:
    """Periksa semua kolom teks sebelum menjalankan INSERT ke SQLite."""
    for field_name in text_fields:
        result = scan_text(row.get(field_name, ""))
        if not result.is_clean:
            log_sanitizer_event(audit_log_path, field_name, result)
            return False

    columns = ", ".join(row.keys())
    placeholders = ", ".join("?" for _ in row)
    conn.execute(f"INSERT INTO {table} ({columns}) VALUES ({placeholders})", tuple(row.values()))
    conn.commit()
    return True
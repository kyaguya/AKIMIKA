import base64
import json
import re
import sqlite3
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote
from .entropy import shannon_entropy
from .patterns import SECRET_PATTERNS

ENTROPY_THRESHOLD = 4.5
MIN_LENGTH_FOR_ENTROPY_CHECK = 16

# Karakter tak terlihat (zero-width) yang sering dipakai untuk memutus pola regex
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
# Token kandidat panjang (tanpa spasi/kutip) untuk pengecekan entropi per-token
_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-+/=.]{16,}")
# Kandidat string Base64
_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/=])")
# Validasi nama tabel/kolom SQLite yang sah
_SQL_IDENTIFIER_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")


@dataclass
class SanitizeResult:
    is_clean: bool
    reasons: list[str] = field(default_factory=list)


def _normalize_text(text: str) -> str:
    """Normalisasi Unicode NFKC dan hapus karakter zero-width untuk mencegah bypass."""
    normalized = unicodedata.normalize("NFKC", text)
    return _ZERO_WIDTH_RE.sub("", normalized)


def _extract_decoded_variants(text: str) -> list[str]:
    """Hasilkan variasi teks hasil decode URL dan Base64 untuk mendeteksi secret yang disamarkan."""
    variants: list[str] = []

    # 1. URL-decoded variant
    url_decoded = unquote(text)
    if url_decoded != text:
        variants.append(url_decoded)

    # 2. Base64-decoded candidate tokens
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        # Pastikan panjang kelipatan 4
        padded = token + "=" * ((4 - len(token) % 4) % 4)
        try:
            raw_bytes = base64.b64decode(padded, validate=True)
            decoded_str = raw_bytes.decode("utf-8", errors="ignore")
            if len(decoded_str) >= 8 and any(ch.isprintable() for ch in decoded_str):
                variants.append(decoded_str)
        except Exception:
            continue

    return variants


def _scan_single_layer(text: str, prefix: str = "") -> list[str]:
    """Jalankan pengecekan pola regex dan entropi pada satu lapisan teks."""
    reasons: list[str] = []

    # Sinyal 1: Cek pola bentuk secret yang sudah dikenal (Regex)
    for name, pattern in SECRET_PATTERNS.items():
        if pattern.search(text):
            reasons.append(f"{prefix}pattern_match:{name}")

    # Sinyal 2a: Cek entropi keseluruhan teks jika panjang mencukupi
    if len(text) >= MIN_LENGTH_FOR_ENTROPY_CHECK:
        if shannon_entropy(text) >= ENTROPY_THRESHOLD:
            reasons.append(f"{prefix}high_entropy")

    # Sinyal 2b: Cek entropi per-token agar secret tidak lolos saat disisipkan dalam kalimat panjang
    for token_match in _TOKEN_RE.finditer(text):
        token = token_match.group(0)
        if shannon_entropy(token) >= ENTROPY_THRESHOLD:
            tag = f"{prefix}high_entropy_token"
            if tag not in reasons:
                reasons.append(tag)
            break

    return reasons


def scan_text(text: str) -> SanitizeResult:
    try:
        if not isinstance(text, str):
            return SanitizeResult(is_clean=False, reasons=["invalid_input_type"])

        normalized = _normalize_text(text)
        reasons = _scan_single_layer(normalized)

        # Sinyal 3: Periksa varian teks yang di-encode (Base64 / URL-encoded)
        for variant in _extract_decoded_variants(normalized):
            variant_reasons = _scan_single_layer(_normalize_text(variant), prefix="decoded:")
            for r in variant_reasons:
                if r not in reasons:
                    reasons.append(r)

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
    if not row or not _SQL_IDENTIFIER_RE.match(table):
        return False

    for col in row.keys():
        if not _SQL_IDENTIFIER_RE.match(str(col)):
            return False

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

def log_sanitizer_event(
    audit_log_path: str | Path,
    field_name: str,
    result: SanitizeResult,
    channel: str = "api",
    actor_id: str = "anonymous",
) -> None:
    """Catat metadata penolakan ke JSON Lines dan teruskan sinyal exfiltration ke SOC."""
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "field": field_name,
        "reasons": result.reasons,
    }
    log_file = Path(audit_log_path)
    log_file.parent.mkdir(parents=True, exist_ok=True)
    with log_file.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")

    from app.SOC.model import SecurityEvent, ThreatSeverity
    from app.SOC.responder import soc_responder

    is_pattern = any("pattern_match:" in r for r in result.reasons)
    soc_responder.ingest(
        SecurityEvent(
            source="sanitizer",
            event_type="secret_exfiltration" if is_pattern else "high_entropy_payload",
            actor_id=actor_id,
            channel=channel,
            severity=ThreatSeverity.CRITICAL if is_pattern else ThreatSeverity.MEDIUM,
            details={"field": field_name, "reasons": result.reasons},
        )
    )
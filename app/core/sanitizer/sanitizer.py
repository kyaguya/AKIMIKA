from dataclasses import dataclass, field
from .entropy import shannon_entropy
from .patterns import SECRET_PATTERNS

ENTROPY_THRESHOLD = 4.0  # bit/karakter -- hasil eksperimenmu sendiri terhadap corpus
MIN_LENGTH_FOR_ENTROPY_CHECK = 16  # string pendek terlalu gampang false-positive

@dataclass
class SanitizeResult:
    is_clean: bool
    reasons: list[str] = field(default_factory=list)

def scan_text(text: str) -> SanitizeResult:
    try:
        reasons = []
        # Sinyal 1: regex -- bentuk yang SUDAH DIKENAL
        for name, pattern in SECRET_PATTERNS.items():
            if pattern.search(text):
                reasons.append(f"pattern_match:{name}")

        # Sinyal 2: entropy -- token ACAK yang TIDAK cocok pola manapun
        if len(text) >= MIN_LENGTH_FOR_ENTROPY_CHECK:
            if shannon_entropy(text) >= ENTROPY_THRESHOLD:
                reasons.append("high_entropy")

        return SanitizeResult(is_clean=(len(reasons) == 0), reasons=reasons)
    except Exception:
        # FAIL-CLOSED: apa pun errornya, anggap KOTOR. Jangan pernah
        # membiarkan exception di sini berarti "anggap bersih".
        return SanitizeResult(is_clean=False, reasons=["internal_error"])

def log_sanitizer_event(audit_log_path: str, field_name: str, result: SanitizeResult) -> None:
    import json, datetime
    event = {
        "timestamp": datetime.datetime.utcnow().isoformat(),
        "field": field_name,
        "reasons": result.reasons,
        # SENGAJA TIDAK ADA key 'text' atau 'value' di sini -- lihat constraint di atas
    }
    with open(audit_log_path, "a") as f:
        f.write(json.dumps(event) + "\n")

def safe_insert(conn, table: str, row: dict, text_fields: list[str], audit_log_path: str) -> bool:
    for field_name in text_fields:
        result = scan_text(row.get(field_name, ""))
        if not result.is_clean:
            log_sanitizer_event(audit_log_path, field_name, result)
            return False  # TOLAK -- tidak ada INSERT yang dijalankan

    columns = ", ".join(row.keys())
    placeholders = ", ".join("?" for _ in row)
    conn.execute(f"INSERT INTO {table} ({columns}) VALUES ({placeholders})", tuple(row.values()))
    conn.commit()
    return True

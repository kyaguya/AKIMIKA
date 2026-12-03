import hashlib
import hmac
from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error, InvalidHashError

_hasher = PasswordHasher()


def hash_password(plain: str) -> str:
    if not isinstance(plain, str) or len(plain) < 8:
        raise ValueError("Password minimal 8 karakter.")
    return _hasher.hash(plain)


def verify_password(plain: str, hashed: str) -> bool:
    if not isinstance(plain, str) or not isinstance(hashed, str) or not plain or not hashed:
        return False
    try:
        _hasher.verify(hashed, plain)
        return True
    except (Argon2Error, InvalidHashError):
        return False


def constant_time_equals(val_a: str, val_b: str) -> bool:
    """Bandingkan dua string rahasia dalam waktu konstan (anti timing-attack)."""
    if not isinstance(val_a, str) or not isinstance(val_b, str):
        return False
    if not val_a or not val_b:
        return False
    return hmac.compare_digest(val_a.encode("utf-8"), val_b.encode("utf-8"))


def secret_fingerprint(secret_value: str) -> str:
    """Hasilkan fingerprint SHA-256 pendek (non-reversibel) untuk pelacakan rotasi tanpa membocorkan secret."""
    digest = hashlib.sha256(secret_value.encode("utf-8")).hexdigest()
    return f"sha256:{digest[:12]}"
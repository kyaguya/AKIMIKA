from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

# time_cost, memory_cost, parallelism adalah "seberapa berat" hashing-nya.
# Default argon2-cffi sudah aman untuk kebanyakan kasus; kamu boleh
# membenchmark sendiri di mesinmu kalau mau menyesuaikan.
_hasher = PasswordHasher()

def hash_password(plain: str) -> str:
    return _hasher.hash(plain)

def verify_password(plain: str, hashed: str) -> bool:
    try:
        _hasher.verify(hashed, plain)
        return True
    except VerifyMismatchError:
        # Password SALAH -- ini bukan bug, ini hasil normal verifikasi gagal
        return False

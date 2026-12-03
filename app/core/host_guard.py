from fastapi import Request, HTTPException, status
from typing import List, Optional

class HostGuard:
    def __init__(self, allowed_hosts: Optional[List[str]] = None):
        # Daftar host atau domain yang diizinkan (misal: localhost, 127.0.0.1, atau domain produksi)
        self.allowed_hosts = allowed_hosts or ["localhost", "127.0.0.1", "testserver"]

    def __call__(self, request: Request):
        host_header = request.headers.get("host", "")
        # Ambil nama host murni tanpa port jika ada (misal: localhost:8000 -> localhost)
        hostname = host_header.split(":")[0]

        # Jika allowlist berisi wildcard atau kosong, izinkan (opsional, tapi fail-closed lebih aman)
        if "*" in self.allowed_hosts:
            return

        if hostname not in self.allowed_hosts:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied: Host '{hostname}' is not allowed by Host Guard."
            )

# Instansiasi default guard
host_guard = HostGuard()
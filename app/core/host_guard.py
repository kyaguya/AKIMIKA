from typing import List, Optional
from fastapi import HTTPException, Request, status
from app.core.config import settings


def _extract_hostname(host_header: str) -> str:
    raw = host_header.strip().lower()
    if not raw:
        return ""
    if raw.startswith("["):
        end = raw.find("]")
        return raw[1:end] if end != -1 else ""
    return raw.split(":")[0]


class HostGuard:
    def __init__(self, allowed_hosts: Optional[List[str]] = None):
        self.allowed_hosts = allowed_hosts

    def __call__(self, request: Request):
        effective_hosts = [
            h.strip().lower()
            for h in (self.allowed_hosts if self.allowed_hosts is not None else settings.allowed_hosts)
            if h.strip()
        ]
        if not effective_hosts or "*" in effective_hosts:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Host allowlist configuration invalid.",
            )

        hostname = _extract_hostname(request.headers.get("host", ""))
        if not hostname or hostname not in effective_hosts:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied: Host '{hostname}' is not allowed by Host Guard.",
            )


host_guard = HostGuard()
import threading
import time
from collections import defaultdict, deque
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

MAX_REQUEST_BODY_BYTES = 65_536  # 64 KiB batas ukuran HTTP body mentah
SENSITIVE_RATE_LIMITS: dict[str, tuple[int, int]] = {
    "/api/v1/setup": (5, 60),
    "/api/v1/login": (15, 60),
    "/api/v1/chat": (30, 60),
    "/api/v1/approvals": (30, 60),
}


class SlidingWindowRateLimiter:
    """Rate limiter in-memory thread-safe untuk melindungi endpoint sensitif."""

    def __init__(self) -> None:
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, max_requests: int, window_seconds: int) -> bool:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._buckets[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= max_requests:
                return False
            bucket.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


api_rate_limiter = SlidingWindowRateLimiter()


class TransportSecurityMiddleware(BaseHTTPMiddleware):
    """Enforce batas ukuran body, Content-Type JSON, dan rate limit endpoint sensitif."""

    def __init__(
        self,
        app,
        *,
        max_body_bytes: int = MAX_REQUEST_BODY_BYTES,
        rate_limiter: SlidingWindowRateLimiter | None = None,
    ) -> None:
        super().__init__(app)
        self.max_body_bytes = max_body_bytes
        self.rate_limiter = rate_limiter or api_rate_limiter

    async def dispatch(self, request: Request, call_next) -> Response:
        path = request.url.path
        method = request.method.upper()

        # 1. Rate limiting pada endpoint sensitif API
        for prefix, (limit, window) in SENSITIVE_RATE_LIMITS.items():
            if path == prefix or path.startswith(f"{prefix}/"):
                client_host = request.client.host if request.client else "unknown"
                session_hint = request.cookies.get("session_id", "")[:12]
                bucket_key = f"{prefix}:{client_host}:{session_hint}"
                if not self.rate_limiter.allow(bucket_key, limit, window):
                    return JSONResponse(
                        status_code=429,
                        content={"detail": "Terlalu banyak permintaan ke endpoint sensitif. Coba lagi nanti."},
                    )
                break

        # 2. Validasi Content-Type dan ukuran body untuk metode mutasi pada /api/
        if path.startswith("/api/") and method in {"POST", "PUT", "PATCH"}:
            content_length = request.headers.get("content-length")
            if content_length is not None:
                try:
                    if int(content_length) > self.max_body_bytes:
                        return JSONResponse(
                            status_code=413,
                            content={"detail": f"Ukuran request body melebihi batas maksimum ({self.max_body_bytes} bytes)."},
                        )
                except ValueError:
                    return JSONResponse(status_code=400, content={"detail": "Header Content-Length tidak valid."})

            raw_body = await request.body()
            if len(raw_body) > self.max_body_bytes:
                return JSONResponse(
                    status_code=413,
                    content={"detail": f"Ukuran request body melebihi batas maksimum ({self.max_body_bytes} bytes)."},
                )

            if raw_body:
                content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
                if content_type != "application/json":
                    return JSONResponse(
                        status_code=415,
                        content={"detail": "Content-Type wajib 'application/json'."},
                    )

        return await call_next(request)
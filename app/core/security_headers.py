from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        # call_next() menjalankan SISA proses (route handler, dll)
        # dan mengembalikan response-nya ke variabel `response`
        response = await call_next(request)

        # Baris-baris ini jalan untuk SEMUA response, apa pun hasilnya
        # (200 sukses, 404 not found, 500 error -- semua kena)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        )
        return response
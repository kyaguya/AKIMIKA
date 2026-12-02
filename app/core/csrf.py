import secrets
import hmac

def generate_csrf_token() -> str:
    # Token CSRF harus random, unik, dan cukup panjang agar sulit ditebak.
    return secrets.token_urlsafe(32)

def validate_csrf_token(token_from_request: str, token_in_session: str) -> bool:
    if not token_from_request or not token_in_session:
        return False
    # compare_digest membandingkan SELURUH panjang string dalam waktu
    # konstan -- tidak berhenti di karakter pertama yang beda seperti `==`
    return hmac.compare_digest(token_from_request, token_in_session)
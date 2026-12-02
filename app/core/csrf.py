import hmac
import secrets


def generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def validate_csrf_token(token_from_request: str, token_in_session: str) -> bool:
    if not token_from_request or not token_in_session:
        return False
    return hmac.compare_digest(token_from_request, token_in_session)
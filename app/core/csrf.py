import secrets
from app.core.security import constant_time_equals


def generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def validate_csrf_token(token_from_request: str, token_in_session: str) -> bool:
    return constant_time_equals(token_from_request, token_in_session)
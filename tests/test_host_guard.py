import pytest
from pydantic import ValidationError
from app.core.config import Settings


def test_default_host_is_localhost():
    s = Settings()
    assert s.host == "127.0.0.1"


def test_reject_wildcard_host_without_flag():
    with pytest.raises(ValidationError):
        Settings(host="0.0.0.0")


def test_reject_external_domain_without_flag():
    with pytest.raises(ValidationError):
        Settings(host="evil.example.com")


def test_allow_non_localhost_with_explicit_flag():
    s = Settings(
        host="0.0.0.0",
        allow_non_localhost_bind_i_understand_the_risk=True,
    )
    assert s.host == "0.0.0.0"
import pytest
from pydantic import SecretStr, ValidationError

from src.core.config import Settings
from src.facts.credentials import CredentialConfigurationError, pepper_bytes


def test_producer_pepper_requires_256_bit_hex_value():
    assert pepper_bytes("ab" * 32) == bytes.fromhex("ab" * 32)
    with pytest.raises(CredentialConfigurationError):
        pepper_bytes("short")


def test_production_settings_require_a_credential_pepper():
    with pytest.raises(ValidationError, match="PRODUCER_CREDENTIAL_PEPPER is required"):
        Settings(app_env="production")
    configured = Settings(app_env="production", producer_credential_pepper="cd" * 32)
    assert isinstance(configured.producer_credential_pepper, SecretStr)


@pytest.mark.parametrize("value", ["not-hex", "aa", "bb" * 31])
def test_settings_reject_malformed_pepper(value):
    with pytest.raises(ValidationError, match="64 hexadecimal characters"):
        Settings(producer_credential_pepper=value)

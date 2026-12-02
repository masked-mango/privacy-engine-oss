import pytest

from privacy_engine.config.keys import hmac_key_env_var, resolve_hmac_key
from privacy_engine.core.errors import ConfigurationError


def test_hmac_key_env_var_naming_convention() -> None:
    assert hmac_key_env_var("insurance") == "PRIVACY_ENGINE_HMAC_KEY__INSURANCE"
    assert hmac_key_env_var("hr") == "PRIVACY_ENGINE_HMAC_KEY__HR"


def test_missing_key_raises_named_configuration_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PRIVACY_ENGINE_HMAC_KEY__INSURANCE", raising=False)
    with pytest.raises(ConfigurationError) as exc_info:
        resolve_hmac_key("insurance")
    assert exc_info.value.key == "PRIVACY_ENGINE_HMAC_KEY__INSURANCE"


def test_empty_key_raises_configuration_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__INSURANCE", "")
    with pytest.raises(ConfigurationError):
        resolve_hmac_key("insurance")


def test_short_key_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__INSURANCE", "tooshort")  # 8 bytes < 16
    with pytest.raises(ConfigurationError, match="at least 16 bytes"):
        resolve_hmac_key("insurance")


def test_valid_key_resolves_to_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__INSURANCE", "a-key-that-is-long-enough")
    key = resolve_hmac_key("insurance")
    assert isinstance(key, bytes)
    assert key == b"a-key-that-is-long-enough"


def test_key_resolution_is_scoped_per_domain_pack(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__INSURANCE", "insurance-key-long-enough")
    monkeypatch.delenv("PRIVACY_ENGINE_HMAC_KEY__HR", raising=False)
    assert resolve_hmac_key("insurance") == b"insurance-key-long-enough"
    with pytest.raises(ConfigurationError):
        resolve_hmac_key("hr")


def test_error_message_never_contains_the_key_value(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRIVACY_ENGINE_HMAC_KEY__INSURANCE", "short")
    with pytest.raises(ConfigurationError) as exc_info:
        resolve_hmac_key("insurance")
    assert "short" not in str(exc_info.value)

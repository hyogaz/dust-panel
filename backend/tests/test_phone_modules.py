from __future__ import annotations

import asyncio
import stat
from pathlib import Path

import pytest

from app import adapters
from app.config import Settings
from app.registry import MODULE_BY_ID
from app.targets import classify_target

PHONE_MODULES = {"phoneinfoga", "numverify", "twilio_lookup"}


def make_settings(**overrides: object) -> Settings:
    values: dict[str, object] = {"api_keys": {}, "binaries": {}}
    values.update(overrides)
    return Settings(**values)  # type: ignore[arg-type]


def test_phone_modules_registered() -> None:
    assert PHONE_MODULES <= set(MODULE_BY_ID)
    assert set(adapters.ADAPTERS) == set(MODULE_BY_ID)
    assert len(MODULE_BY_ID) == 41
    for module_id in PHONE_MODULES:
        spec = MODULE_BY_ID[module_id]
        assert spec.category == "phone"
        assert spec.target_types == ("phone",)
    assert MODULE_BY_ID["phoneinfoga"].binary == "phoneinfoga"
    assert MODULE_BY_ID["numverify"].api_keys == ("numverify",)
    assert MODULE_BY_ID["twilio_lookup"].api_keys == ("twilio_sid", "twilio_token")


def test_phone_target_detection() -> None:
    assert classify_target("+55 11 99999-9999") == ("phone", "+5511999999999")
    assert classify_target("+1 (201) 555-0123") == ("phone", "+12015550123")
    assert classify_target("+5511999999999") == ("phone", "+5511999999999")
    # Número puro sem "+" não vira phone: continua username.
    assert classify_target("5511999999999") == ("username", "5511999999999")
    assert classify_target("12345678") == ("username", "12345678")
    # Demais tipos intactos.
    assert classify_target("192.0.2.10") == ("ip", "192.0.2.10")
    assert classify_target("Example.COM") == ("domain", "example.com")
    assert classify_target("user@Example.com") == ("email", "user@example.com")
    assert classify_target("@some_user") == ("username", "some_user")
    with pytest.raises(ValueError):
        classify_target("+123")  # curto demais para E.164
    with pytest.raises(ValueError):
        classify_target("+0123456789")  # código de país não começa com 0


def test_phone_keyed_modules_skipped_without_api_key() -> None:
    settings = make_settings()
    for adapter in (adapters.numverify_adapter, adapters.twilio_lookup_adapter):
        result = asyncio.run(adapter("+5511999999999", "phone", settings))
        assert result.status == "skipped"
        assert result.reason == "no API key"
        assert result.entities == []
    # Twilio exige SID e token: só um dos dois também pula.
    partial = make_settings(api_keys={"twilio_sid": "AC-test"})
    result = asyncio.run(
        adapters.twilio_lookup_adapter("+5511999999999", "phone", partial)
    )
    assert result.status == "skipped"
    assert result.reason == "no API key"


def test_numverify_parsing(monkeypatch) -> None:
    captured: dict = {}

    async def fake_http_json(module, settings, method, url, **kwargs):
        captured.update(module=module, method=method, url=url, **kwargs)
        return 200, {
            "valid": True,
            "number": "5511999999999",
            "local_format": "011 99999-9999",
            "international_format": "+55 11 99999-9999",
            "country_prefix": "+55",
            "country_code": "BR",
            "country_name": "Brazil",
            "location": "Sao Paulo",
            "carrier": "Vivo",
            "line_type": "mobile",
        }

    monkeypatch.setattr(adapters, "_http_json", fake_http_json)
    settings = make_settings(api_keys={"numverify": "test-key"})
    result = asyncio.run(
        adapters.numverify_adapter("+5511999999999", "phone", settings)
    )
    assert result.status == "completed"
    assert captured["params"]["number"] == "5511999999999"
    entity = result.entities[0]
    assert entity.type == "phone"
    assert entity.value == "+5511999999999"
    assert entity.metadata["valid"] is True
    assert entity.metadata["carrier"] == "Vivo"
    assert entity.metadata["line_type"] == "mobile"
    assert entity.country == "Brazil"
    assert "test-key" not in str(entity.metadata)


def test_twilio_lookup_parsing(monkeypatch) -> None:
    captured: dict = {}

    async def fake_http_json(module, settings, method, url, **kwargs):
        captured.update(module=module, method=method, url=url, **kwargs)
        return 200, {
            "valid": True,
            "phone_number": "+5511999999999",
            "national_format": "(11) 99999-9999",
            "country_code": "BR",
            "line_type_intelligence": {
                "type": "mobile",
                "carrier_name": "Vivo",
                "mobile_country_code": "724",
                "mobile_network_code": "06",
                "error_code": None,
            },
        }

    monkeypatch.setattr(adapters, "_http_json", fake_http_json)
    settings = make_settings(
        api_keys={"twilio_sid": "AC-test", "twilio_token": "test-token"}
    )
    result = asyncio.run(
        adapters.twilio_lookup_adapter("+5511999999999", "phone", settings)
    )
    assert result.status == "completed"
    assert captured["auth"] == ("AC-test", "test-token")
    assert captured["params"]["Fields"] == "line_type_intelligence"
    entity = result.entities[0]
    assert entity.type == "phone"
    assert entity.metadata["carrier"] == "Vivo"
    assert entity.metadata["line_type"] == "mobile"
    assert entity.country == "BR"
    assert "test-token" not in str(entity.metadata)


def _write_executable(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def test_phoneinfoga_cli_fake(tmp_path: Path) -> None:
    args_log = tmp_path / "phoneinfoga-args.log"
    fake = _write_executable(
        tmp_path / "phoneinfoga",
        f"""#!/usr/bin/env python3
import sys
with open({str(args_log)!r}, "w", encoding="utf-8") as handle:
    handle.write(" ".join(sys.argv[1:]))
print("Running local scan...")
print("Country: Brazil")
print("Carrier: Vivo")
print("Line type: mobile")
print("Google search: https://www.google.com/search?q=%2B5511999999999")
print("2 scanner(s) succeeded")
""",
    )
    settings = make_settings(binaries={"phoneinfoga": str(fake)})
    result = asyncio.run(
        adapters.phoneinfoga_adapter("+5511999999999", "phone", settings)
    )
    assert result.status == "completed"
    assert args_log.read_text(encoding="utf-8") == "scan -n +5511999999999"
    phone = result.entities[0]
    assert phone.type == "phone"
    assert phone.metadata["country"] == "Brazil"
    assert phone.metadata["carrier"] == "Vivo"
    assert phone.metadata["line_type"] == "mobile"
    assert phone.country == "Brazil"
    urls = [e.value for e in result.entities if e.type == "url"]
    assert urls == ["https://www.google.com/search?q=%2B5511999999999"]

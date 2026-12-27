from __future__ import annotations

import asyncio
import stat
from pathlib import Path

from app import adapters
from app.config import Settings
from app.registry import MODULE_BY_ID

NEW_MODULES = {
    "wayback", "github_profile", "gravatar", "blockstream", "urlhaus",
    "certspotter", "emailrep", "otx", "greynoise", "ipinfo",
    "securitytrails", "assetfinder", "amass", "gau", "httpx",
}


def make_settings(**overrides: object) -> Settings:
    values: dict[str, object] = {"api_keys": {}, "binaries": {}}
    values.update(overrides)
    return Settings(**values)  # type: ignore[arg-type]


def test_new_modules_registered_with_adapters() -> None:
    assert NEW_MODULES <= set(MODULE_BY_ID)
    assert set(adapters.ADAPTERS) == set(MODULE_BY_ID)
    assert len(MODULE_BY_ID) == 38
    # GitHub works without a token; the token only raises the rate limit.
    assert MODULE_BY_ID["github_profile"].api_keys == ()
    assert MODULE_BY_ID["httpx"].active is True
    assert MODULE_BY_ID["httpx"].default_enabled is False
    assert MODULE_BY_ID["amass"].default_enabled is False
    assert MODULE_BY_ID["gau"].default_enabled is False
    for module_id in ("assetfinder", "amass", "gau", "httpx"):
        assert MODULE_BY_ID[module_id].binary == module_id


def test_keyed_modules_skipped_without_api_key() -> None:
    settings = make_settings()
    cases = [
        (adapters.emailrep_adapter, "user@example.com", "email"),
        (adapters.otx_adapter, "example.com", "domain"),
        (adapters.greynoise_adapter, "192.0.2.10", "ip"),
        (adapters.ipinfo_adapter, "192.0.2.10", "ip"),
        (adapters.securitytrails_adapter, "example.com", "domain"),
    ]
    for adapter, target, target_type in cases:
        result = asyncio.run(adapter(target, target_type, settings))
        assert result.status == "skipped"
        assert result.reason == "no API key"
        assert result.entities == []


def test_blockstream_rejects_ethereum_address() -> None:
    result = asyncio.run(
        adapters.blockstream_adapter(
            "0x0000000000000000000000000000000000000000", "wallet", make_settings()
        )
    )
    assert result.status == "skipped"
    assert "Bitcoin" in result.reason


def test_wayback_parsing(monkeypatch) -> None:
    captured: dict = {}

    async def fake_http_json(module, settings, method, url, **kwargs):
        captured.update(module=module, method=method, url=url, **kwargs)
        return 200, [
            ["timestamp", "original", "statuscode", "mimetype"],
            ["20240101000000", "https://example.com/", "200", "text/html"],
            ["20240202000000", "https://www.example.com/about", "301", "text/html"],
            ["20240303000000", "not-a-url", "200", "text/html"],
        ]

    monkeypatch.setattr(adapters, "_http_json", fake_http_json)
    result = asyncio.run(
        adapters.wayback_adapter("example.com", "domain", make_settings())
    )
    assert captured["params"]["url"] == "*.example.com"
    assert captured["params"]["limit"] == 100
    assert result.status == "completed"
    assert [entity.value for entity in result.entities] == [
        "https://example.com/",
        "https://www.example.com/about",
    ]
    first = result.entities[0]
    assert first.metadata["timestamp"] == "20240101000000"
    assert first.metadata["status_code"] == "200"
    assert first.metadata["archive_url"] == (
        "https://web.archive.org/web/20240101000000/https://example.com/"
    )


def test_github_profile_parsing_without_and_with_token(monkeypatch) -> None:
    seen_headers: list[dict] = []

    async def fake_http_json(module, settings, method, url, **kwargs):
        seen_headers.append(kwargs.get("headers") or {})
        if url.endswith("/orgs"):
            return 200, [{"login": "example-org", "description": "Org"}]
        if url.endswith("/repos"):
            return 200, [{
                "full_name": "some_user/project", "name": "project",
                "html_url": "https://github.com/some_user/project",
                "description": "Demo", "language": "Python",
                "stargazers_count": 3, "forks_count": 1, "fork": False,
                "updated_at": "2026-01-01T00:00:00Z",
            }]
        return 200, {
            "login": "some_user", "name": "Some User", "type": "User",
            "html_url": "https://github.com/some_user",
            "public_repos": 1, "followers": 2, "following": 3,
            "created_at": "2020-01-01T00:00:00Z",
        }

    monkeypatch.setattr(adapters, "_http_json", fake_http_json)
    result = asyncio.run(
        adapters.github_profile_adapter("some_user", "username", make_settings())
    )
    assert result.status == "completed"
    assert [entity.type for entity in result.entities] == [
        "profile", "org", "repository",
    ]
    assert result.entities[0].metadata["followers"] == 2
    assert all("Authorization" not in headers for headers in seen_headers)

    seen_headers.clear()
    settings = make_settings(api_keys={"github": "fake-token-for-test"})
    result = asyncio.run(
        adapters.github_profile_adapter("some_user", "username", settings)
    )
    assert result.status == "completed"
    assert seen_headers[0]["Authorization"] == "Bearer fake-token-for-test"
    assert "fake-token-for-test" not in str(
        [entity.to_dict() for entity in result.entities]
    )


def test_urlhaus_parsing_and_no_results(monkeypatch) -> None:
    captured: dict = {}

    async def fake_http_json(module, settings, method, url, **kwargs):
        captured.update(method=method, url=url, **kwargs)
        return 200, {
            "query_status": "ok",
            "host": "example.com",
            "urls": [{
                "url": "https://example.com/bad.exe",
                "url_status": "online",
                "threat": "malware_download",
                "tags": ["exe"],
                "date_added": "2026-01-01 00:00:00 UTC",
                "reporter": "tester",
            }],
        }

    monkeypatch.setattr(adapters, "_http_json", fake_http_json)
    result = asyncio.run(
        adapters.urlhaus_adapter("example.com", "domain", make_settings())
    )
    assert captured["method"] == "POST"
    assert captured["url"].endswith("/v1/host/")
    assert captured["form_body"] == {"host": "example.com"}
    assert result.status == "completed"
    assert len(result.entities) == 1
    assert result.entities[0].severity == "high"
    assert result.entities[0].metadata["threat"] == "malware_download"

    async def fake_no_results(module, settings, method, url, **kwargs):
        return 200, {"query_status": "no_results"}

    monkeypatch.setattr(adapters, "_http_json", fake_no_results)
    result = asyncio.run(
        adapters.urlhaus_adapter("192.0.2.10", "ip", make_settings())
    )
    assert result.status == "completed"
    assert result.entities == []


def _write_executable(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def test_assetfinder_cli_fake(tmp_path: Path) -> None:
    args_log = tmp_path / "assetfinder-args.log"
    fake = _write_executable(
        tmp_path / "assetfinder",
        f"""#!/usr/bin/env python3
import sys
with open({str(args_log)!r}, "w", encoding="utf-8") as handle:
    handle.write(" ".join(sys.argv[1:]))
print("example.com")
print("www.example.com")
print("api.example.com")
print("unrelated.test")
""",
    )
    settings = make_settings(binaries={"assetfinder": str(fake)})
    result = asyncio.run(
        adapters.assetfinder_adapter("example.com", "domain", settings)
    )
    assert result.status == "completed"
    assert {entity.value for entity in result.entities} == {
        "example.com", "www.example.com", "api.example.com",
    }
    assert args_log.read_text(encoding="utf-8") == "--subs-only example.com"


def test_httpx_cli_fake(tmp_path: Path) -> None:
    fake = _write_executable(
        tmp_path / "httpx",
        """#!/usr/bin/env python3
import json
print(json.dumps({
    "url": "https://example.com",
    "status_code": 200,
    "title": "Example Domain",
    "technologies": ["Nginx"],
    "webserver": "nginx",
    "host": "192.0.2.10",
}))
""",
    )
    settings = make_settings(binaries={"httpx": str(fake)})
    result = asyncio.run(
        adapters.httpx_adapter("example.com", "domain", settings)
    )
    assert result.status == "completed"
    assert [entity.type for entity in result.entities] == ["url", "ip"]
    assert result.entities[0].metadata["status_code"] == 200
    assert result.entities[0].metadata["technologies"] == ["Nginx"]

from __future__ import annotations

import asyncio
import stat
import time
from pathlib import Path

from fastapi.testclient import TestClient

from app import adapters
from app.config import Settings
from app.entities import Entity, ModuleResult
from app.main import create_app
from app.registry import MODULE_BY_ID
from app.security import hash_password, verify_password
from app.targets import classify_target
from app.worker import run_worker

TEST_PASSWORD = "test-password-not-a-real-credential"


def make_settings(tmp_path: Path, **overrides: object) -> Settings:
    values: dict[str, object] = {
        "app_username": "operator",
        "app_password_hash": hash_password(TEST_PASSWORD, iterations=1_000),
        "jwt_secret": "test-jwt-secret-with-enough-entropy",
        "database_path": tmp_path / "osint.db",
        "execution_mode": "inline",
        "allow_active_scan": False,
        "api_keys": {},
        "binaries": {},
    }
    values.update(overrides)
    return Settings(**values)  # type: ignore[arg-type]


def login(client: TestClient) -> dict[str, str]:
    response = client.post(
        "/api/login", json={"username": "operator", "password": TEST_PASSWORD}
    )
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def wait_scan(client: TestClient, headers: dict[str, str], scan_id: str) -> dict:
    deadline = time.time() + 5
    detail: dict = {}
    while time.time() < deadline:
        response = client.get(f"/api/scans/{scan_id}", headers=headers)
        assert response.status_code == 200
        detail = response.json()
        if detail["status"] in {"completed", "partial"}:
            return detail
        time.sleep(0.05)
    raise AssertionError(f"scan did not finish: {detail}")


def test_password_hash_and_target_classification(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    assert verify_password(TEST_PASSWORD, settings)
    assert not verify_password("wrong", settings)
    assert classify_target("Example.COM") == ("domain", "example.com")
    assert classify_target("user@Example.com") == ("email", "user@example.com")
    assert classify_target("192.0.2.10") == ("ip", "192.0.2.10")
    assert classify_target("@some_user") == ("username", "some_user")


def test_auth_required_and_modules_include_bellingcat_profile(tmp_path: Path) -> None:
    with TestClient(create_app(make_settings(tmp_path))) as client:
        assert client.get("/api/modules").status_code == 401
        assert client.get(
            "/api/modules", headers={"Authorization": "Bearer invalid"}
        ).status_code == 401
        headers = login(client)
        response = client.get("/api/modules", headers=headers)
        assert response.status_code == 200
        modules = {item["id"]: item for item in response.json()["modules"]}
        assert "sherlock" in modules
        profile = modules["sherlock_bellingcat"]
        assert profile["name"] == "Sherlock — perfil Bellingcat"
        assert profile["same_engine_as"] == "sherlock"
        assert profile["engine"] == "sherlock-project/sherlock"
        assert profile["default_enabled"] is False
        assert profile["reference_url"].endswith("/more/all-tools/sherlock")
        assert "400+ sites" in profile["description"]
        hackers = modules["sherlock_hackers_arise"]
        assert hackers["name"] == "Sherlock — perfil Hackers Arise"
        assert hackers["same_engine_as"] == "sherlock"
        assert hackers["engine"] == "sherlock-project/sherlock"
        assert hackers["default_enabled"] is False
        assert "hackers-arise.com" in hackers["reference_url"]
        assert "400+ sites" in hackers["description"]
        assert modules["shodan"]["status"] == "skipped"
        assert modules["shodan"]["reason"] == "no API key"


def test_login_rate_limit(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, login_rate_limit=2)
    with TestClient(create_app(settings)) as client:
        for _ in range(2):
            assert client.post(
                "/api/login", json={"username": "operator", "password": "wrong"}
            ).status_code == 401
        assert client.post(
            "/api/login", json={"username": "operator", "password": "wrong"}
        ).status_code == 429


def test_scan_authorization_no_key_and_active_gate(tmp_path: Path) -> None:
    with TestClient(create_app(make_settings(tmp_path))) as client:
        headers = login(client)
        denied = client.post(
            "/api/scans",
            headers=headers,
            json={"target": "user@example.com", "modules": ["hibp"], "authorized": False},
        )
        assert denied.status_code == 403

        created = client.post(
            "/api/scans",
            headers=headers,
            json={
                "target": "user@example.com",
                "modules": ["hibp"],
                "authorized": True,
                "geolocate": False,
            },
        )
        assert created.status_code == 201, created.text
        detail = wait_scan(client, headers, created.json()["id"])
        run = detail["modules"][0]
        assert run["status"] == "skipped"
        assert run["reason"] == "no API key"

        active = client.post(
            "/api/scans",
            headers=headers,
            json={
                "target": "example.com",
                "modules": ["nuclei", "photon"],
                "authorized": True,
                "active_authorized": False,
                "geolocate": False,
            },
        )
        assert active.status_code == 201
        detail = wait_scan(client, headers, active.json()["id"])
        assert {run["status"] for run in detail["modules"]} == {"skipped"}


def test_cache_map_graph_and_delete(tmp_path: Path, monkeypatch) -> None:
    calls = 0

    async def fake_crtsh(target: str, target_type: str, settings: Settings) -> ModuleResult:
        nonlocal calls
        calls += 1
        return ModuleResult(
            status="completed",
            entities=[
                Entity(type="subdomain", value="www.example.com", confidence=0.9),
                Entity(
                    type="ip", value="192.0.2.10", confidence=0.9,
                    lat=-23.55, lng=-46.63, asn="AS64500", country="Brazil",
                    city="São Paulo",
                ),
            ],
        )

    monkeypatch.setitem(adapters.ADAPTERS, "crtsh", fake_crtsh)
    with TestClient(create_app(make_settings(tmp_path))) as client:
        headers = login(client)
        payload = {
            "target": "example.com", "modules": ["crtsh"],
            "authorized": True, "geolocate": False,
        }
        first = client.post("/api/scans", headers=headers, json=payload)
        assert first.status_code == 201
        first_detail = wait_scan(client, headers, first.json()["id"])
        assert first_detail["score"] > 0
        assert len(first_detail["entities"]) == 2

        second = client.post("/api/scans", headers=headers, json=payload)
        second_detail = wait_scan(client, headers, second.json()["id"])
        assert second_detail["modules"][0]["status"] == "cached"
        assert calls == 1

        points = client.get(
            f"/api/scans/{first.json()['id']}/map", headers=headers
        ).json()
        assert points[0]["ip"] == "192.0.2.10"
        assert points[0]["tool"] == "crtsh"
        graph = client.get(
            f"/api/scans/{first.json()['id']}/graph", headers=headers
        ).json()
        assert len(graph["nodes"]) == 3
        assert len(graph["edges"]) == 2
        assert client.delete(
            f"/api/scans/{first.json()['id']}", headers=headers
        ).status_code == 204
        assert client.get(
            f"/api/scans/{first.json()['id']}", headers=headers
        ).status_code == 404


def _write_executable(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def test_sherlock_profiles_csv_proxy_env_and_dedupe(tmp_path: Path) -> None:
    args_log = tmp_path / "sherlock-args.log"
    fake = _write_executable(
        tmp_path / "sherlock",
        f"""#!/usr/bin/env python3
import csv
import sys
from pathlib import Path
args = sys.argv[1:]
with open({str(args_log)!r}, "a", encoding="utf-8") as handle:
    handle.write(" ".join(args) + "\\n")
if "--csv" in args:
    folder = Path(args[args.index("--folderoutput") + 1])
    with (folder / "some_user.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["username", "name", "url_main", "url_user", "exists", "http_status"],
        )
        writer.writeheader()
        writer.writerow({{
            "username": "some_user", "name": "GitHub",
            "url_main": "https://github.com",
            "url_user": "https://github.com/some_user",
            "exists": "Claimed", "http_status": "200",
        }})
        writer.writerow({{
            "username": "some_user", "name": "Example",
            "url_main": "https://example.com",
            "url_user": "https://example.com/some_user",
            "exists": "Available", "http_status": "404",
        }})
    print("[+] GitHub: https://github.com/some_user")
else:
    output = Path(args[args.index("--output") + 1])
    output.write_text("https://github.com/some_user\\n", encoding="utf-8")
    print("[+] GitHub: https://github.com/some_user")
""",
    )
    settings = make_settings(
        tmp_path,
        binaries={
            "sherlock": str(fake),
            "sherlock_bellingcat": str(fake),
            "sherlock_hackers_arise": str(fake),
        },
        sherlock_bellingcat_timeout_seconds=7,
        sherlock_bellingcat_nsfw=False,
        sherlock_hackers_arise_timeout_seconds=9,
        sherlock_proxy="http://127.0.0.1:18080",
        sherlock_sites=("GitHub",),
    )
    with TestClient(create_app(settings)) as client:
        headers = login(client)
        created = client.post(
            "/api/scans",
            headers=headers,
            json={
                "target": "some_user",
                "modules": ["sherlock", "sherlock_bellingcat", "sherlock_hackers_arise"],
                "authorized": True,
                "geolocate": False,
            },
        )
        assert created.status_code == 201, created.text
        detail = wait_scan(client, headers, created.json()["id"])
        assert {run["status"] for run in detail["modules"]} == {"completed"}
        profiles = [e for e in detail["entities"] if e["type"] == "profile"]
        assert len(profiles) == 1  # dedupe across all three Sherlock profiles
        assert set(profiles[0]["modules"]) == {
            "sherlock", "sherlock_bellingcat", "sherlock_hackers_arise"
        }
        assert profiles[0]["metadata"]["engine"] == "sherlock-project/sherlock"
        assert "127.0.0.1:18080" not in str(detail)  # proxy value never stored/returned

    lines = args_log.read_text(encoding="utf-8").splitlines()
    bellingcat = next(line for line in lines if "--timeout 7" in line)
    assert "--csv" in bellingcat
    assert "--print-found" in bellingcat
    assert "--no-color" in bellingcat
    assert "--nsfw" not in bellingcat
    assert "--proxy" not in bellingcat
    hackers = next(line for line in lines if "--timeout 9" in line)
    assert "--csv" in hackers
    assert "--print-found" in hackers
    assert "--no-color" in hackers
    assert "--site GitHub" in hackers
    assert "--proxy http://127.0.0.1:18080" in hackers


def test_trufflehog_redacts_secret(tmp_path: Path) -> None:
    fake = _write_executable(
        tmp_path / "trufflehog",
        """#!/usr/bin/env python3
import json
print(json.dumps({
    "DetectorName": "Generic",
    "Verified": True,
    "Raw": "super-secret-value",
    "RawV2": "another-secret",
    "SourceMetadata": {"Data": {"Git": {"repository": "https://github.com/example/repo.git", "commit": "abc"}}},
}))
""",
    )
    settings = make_settings(tmp_path, binaries={"trufflehog": str(fake)})
    result = asyncio.run(
        adapters.trufflehog_adapter(
            "https://github.com/example/repo.git", "url", settings
        )
    )
    assert result.status == "completed"
    rendered = str(result.entities[0].to_dict())
    assert "super-secret-value" not in rendered
    assert "another-secret" not in rendered
    assert result.entities[0].metadata["redacted"] is True


def test_exif_missing_binary_is_skipped(tmp_path: Path) -> None:
    settings = make_settings(
        tmp_path, binaries={"exiftool": str(tmp_path / "missing-exiftool")}
    )
    with TestClient(create_app(settings)) as client:
        headers = login(client)
        response = client.post(
            "/api/exif",
            headers=headers,
            data={"authorized": "true"},
            files={"file": ("photo.jpg", b"not-a-real-jpeg", "image/jpeg")},
        )
        assert response.status_code == 201, response.text
        run = response.json()["modules"][0]
        assert run["status"] == "skipped"
        assert run["reason"].startswith("binary not found:")


def test_worker_processes_queued_scan(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, execution_mode="queue")
    with TestClient(create_app(settings)) as client:
        headers = login(client)
        created = client.post(
            "/api/scans",
            headers=headers,
            json={
                "target": "user@example.com", "modules": ["hibp"],
                "authorized": True, "geolocate": False,
            },
        )
        assert created.status_code == 201
        scan_id = created.json()["id"]
        assert created.json()["status"] == "queued"

    async def run_once() -> None:
        task = asyncio.create_task(run_worker(settings))
        try:
            for _ in range(50):
                await asyncio.sleep(0.05)
                from app.db import Database

                detail = Database(settings.database_path).get_scan_detail(scan_id)
                if detail and detail["status"] in {"completed", "partial"}:
                    assert detail["modules"][0]["reason"] == "no API key"
                    return
            raise AssertionError("worker did not process queued scan")
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    asyncio.run(run_once())


def test_all_expected_modules_registered() -> None:
    expected = {
        "maigret", "sherlock", "sherlock_bellingcat", "sherlock_hackers_arise",
        "whatsmyname", "github_profile", "holehe",
        "hibp", "intelx", "gravatar", "emailrep", "theharvester", "subfinder",
        "crtsh", "certspotter", "securitytrails", "assetfinder", "amass",
        "wayback", "gau", "urlscan",
        "photon", "shodan", "censys", "abuseipdb", "virustotal", "urlhaus",
        "otx", "greynoise", "ipinfo", "nuclei", "httpx",
        "trufflehog", "spiderfoot", "exiftool", "blockchair", "etherscan",
        "blockstream", "phoneinfoga", "numverify", "twilio_lookup",
        "osm_companies", "company_website",
    }
    assert set(MODULE_BY_ID) == expected
    assert len(MODULE_BY_ID) == 43

from __future__ import annotations

import asyncio
import csv
import hashlib
import ipaddress
import json
import os
import re
import socket
import sys
import tempfile
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

import httpx

from .companies import (
    analyze_homepage,
    build_overpass_query,
    company_from_element,
    company_metadata,
    is_public_host,
)
from .config import Settings
from .entities import (
    Entity,
    ModuleResult,
    dedupe_entities,
    extract_entities_from_text,
    redact,
)
from .registry import MODULE_BY_ID, binary_path
from .targets import parse_company_query, target_host, target_url

Adapter = Callable[[str, str, Settings], Awaitable[ModuleResult]]

_RATE_LIMITS = {
    "whatsmyname": 1.0,
    "hibp": 1.6,
    "intelx": 2.0,
    "urlscan": 1.0,
    "shodan": 1.0,
    "censys": 1.0,
    "abuseipdb": 1.0,
    "virustotal": 15.0,
    "blockchair": 1.0,
    "etherscan": 0.25,
    "crtsh": 1.0,
    "wayback": 1.0,
    "github_profile": 1.0,
    "gravatar": 1.0,
    "blockstream": 1.0,
    "urlhaus": 1.0,
    "certspotter": 2.0,
    "emailrep": 1.0,
    "otx": 1.0,
    "greynoise": 1.0,
    "ipinfo": 1.0,
    "securitytrails": 1.0,
    "numverify": 1.0,
    "twilio_lookup": 1.0,
    # Política do Nominatim: no máximo 1 req/s.
    "nominatim": 1.0,
    "overpass": 2.0,
}
_rate_locks: dict[str, asyncio.Lock] = {}
_rate_last: dict[str, float] = {}


async def _rate_limit(module: str) -> None:
    delay = _RATE_LIMITS.get(module, 0)
    if not delay:
        return
    lock = _rate_locks.setdefault(module, asyncio.Lock())
    async with lock:
        wait = _rate_last.get(module, 0) + delay - time.monotonic()
        if wait > 0:
            await asyncio.sleep(wait)
        _rate_last[module] = time.monotonic()


def _skipped(reason: str) -> ModuleResult:
    return ModuleResult(status="skipped", reason=reason)


def _failed(error: str) -> ModuleResult:
    # Never include response bodies: providers can echo targets or credentials.
    return ModuleResult(status="failed", error=error[:500])


def _completed(entities: list[Entity], settings: Settings) -> ModuleResult:
    return ModuleResult(
        status="completed",
        entities=dedupe_entities(entities, settings.max_results_per_module),
    )


def _missing_key(module: str, settings: Settings) -> bool:
    return any(not settings.api_key(name) for name in MODULE_BY_ID[module].api_keys)


async def _http_json(
    module: str,
    settings: Settings,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    json_body: dict[str, Any] | None = None,
    form_body: dict[str, Any] | None = None,
    auth: tuple[str, str] | None = None,
) -> tuple[int, Any]:
    await _rate_limit(module)
    request_headers = {"User-Agent": "DustPanel/0.1 private-osint", "Accept": "application/json"}
    if headers:
        request_headers.update(headers)
    async with httpx.AsyncClient(
        timeout=settings.http_timeout_seconds,
        follow_redirects=False,
        trust_env=False,
        proxy=settings.http_proxy_url or None,
        verify=settings.http_ca_bundle or True,
    ) as client:
        response = await client.request(
            method,
            url,
            headers=request_headers,
            params=params,
            json=json_body,
            data=form_body,
            auth=auth,
        )
    if not response.content:
        return response.status_code, None
    try:
        return response.status_code, response.json()
    except ValueError:
        return response.status_code, None


def _http_error(module: str, status: int) -> ModuleResult:
    if status == 429:
        return _failed(f"{module} rate limit reached (HTTP 429)")
    if status in {401, 403}:
        return _failed(f"{module} authentication or permission error (HTTP {status})")
    return _failed(f"{module} request failed (HTTP {status})")


async def _run_cli(
    module: str,
    settings: Settings,
    command: list[str],
    *,
    cwd: str | None = None,
) -> tuple[int, str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": cwd or tempfile.gettempdir(),
        "LANG": "C.UTF-8",
        "PYTHONUNBUFFERED": "1",
        "NO_COLOR": "1",
    }
    process = await asyncio.create_subprocess_exec(
        *command,
        cwd=cwd,
        env=env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(
            process.communicate(), timeout=settings.module_timeout_seconds
        )
    except TimeoutError:
        process.kill()
        await process.wait()
        raise TimeoutError(f"{module} timed out") from None
    limit = 2 * 1024 * 1024
    return (
        process.returncode or 0,
        stdout[:limit].decode("utf-8", errors="replace"),
        stderr[:limit].decode("utf-8", errors="replace"),
    )


def _cli_or_skip(module: str, settings: Settings) -> str | ModuleResult:
    path = binary_path(module, settings)
    if not path:
        return _skipped(f"binary not found: {MODULE_BY_ID[module].binary}")
    return path


def _read_json_files(root: Path) -> list[Any]:
    values: list[Any] = []
    for path in sorted(root.rglob("*.json"))[:50]:
        try:
            if path.stat().st_size <= 5 * 1024 * 1024:
                values.append(json.loads(path.read_text(encoding="utf-8", errors="replace")))
        except (OSError, ValueError):
            continue
    return values


def _walk_dicts(value: Any) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    if isinstance(value, dict):
        found.append(value)
        for item in value.values():
            found.extend(_walk_dicts(item))
    elif isinstance(value, list):
        for item in value:
            found.extend(_walk_dicts(item))
    return found


def _profile_entities_from_json(values: list[Any], username: str) -> list[Entity]:
    entities: list[Entity] = []
    for item in _walk_dicts(values):
        url = ""
        for key in ("url_user", "url", "profile_url", "link"):
            candidate = item.get(key)
            if isinstance(candidate, str) and candidate.startswith(("http://", "https://")):
                url = candidate
                break
        if not url:
            continue
        status = str(item.get("status", "")).lower()
        if status in {"not found", "not_found", "absent", "404"}:
            continue
        site = str(item.get("site") or item.get("name") or urlparse(url).netloc)
        entities.append(
            Entity(
                type="profile",
                value=url,
                label=site,
                url=url,
                confidence=0.8,
                relation="profile_found",
                metadata={"site": site, "username": username},
            )
        )
    return entities


async def maigret_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    binary = _cli_or_skip("maigret", settings)
    if isinstance(binary, ModuleResult):
        return binary
    with tempfile.TemporaryDirectory(prefix="dust-maigret-") as tmp:
        code, stdout, _stderr = await _run_cli(
            "maigret",
            settings,
            [binary, target, "--json", "simple", "--folderoutput", tmp,
             "--no-progressbar", "--timeout", "10"],
            cwd=tmp,
        )
        entities = _profile_entities_from_json(_read_json_files(Path(tmp)), target)
        if not entities:
            entities = [
                Entity(
                    type="profile", value=item.value, label=urlparse(item.value).netloc,
                    url=item.value, confidence=0.7, relation="profile_found",
                    metadata={"username": target},
                )
                for item in extract_entities_from_text(stdout)
                if item.type == "url"
            ]
    if code != 0 and not entities:
        return _failed(f"maigret exited with code {code}")
    return _completed(entities, settings)


SHERLOCK_BELLINGCAT_REFERENCE = (
    "https://bellingcat.gitbook.io/toolkit/more/all-tools/sherlock"
)
SHERLOCK_HACKERS_ARISE_REFERENCE = (
    "https://hackers-arise.com/"
    "open-source-intelligenceosint-sherlock-the-ultimate-username-enumeration-tool/"
)


def _sherlock_profile_metadata(profile: str, settings: Settings) -> dict[str, Any]:
    metadata: dict[str, Any] = {"engine": "sherlock-project/sherlock"}
    if profile == "bellingcat":
        metadata.update(
            {
                "profile": "bellingcat",
                "reference_url": SHERLOCK_BELLINGCAT_REFERENCE,
                "nsfw_enabled": settings.sherlock_bellingcat_nsfw,
            }
        )
    elif profile == "hackers_arise":
        metadata.update(
            {
                "profile": "hackers_arise",
                "reference_url": SHERLOCK_HACKERS_ARISE_REFERENCE,
                # Boolean only: a proxy URL can contain credentials and is never stored.
                "proxy_configured": bool(settings.sherlock_proxy),
                "site_filter": list(settings.sherlock_sites),
            }
        )
    return metadata


def _sherlock_entities_from_csv(
    root: Path, target: str, settings: Settings, profile: str
) -> list[Entity]:
    entities: list[Entity] = []
    for path in sorted(root.rglob("*.csv"))[:20]:
        try:
            with path.open(newline="", encoding="utf-8", errors="replace") as handle:
                for row in csv.DictReader(handle):
                    normalized = {
                        str(key).strip().lower(): (value or "").strip()
                        for key, value in row.items() if key
                    }
                    exists = normalized.get("exists", "").lower()
                    if exists and exists not in {"claimed", "found", "true", "yes", "exists"}:
                        continue
                    url = normalized.get("url_user") or normalized.get("url") or ""
                    if not url.startswith(("http://", "https://")):
                        continue
                    site = normalized.get("name") or normalized.get("site") or urlparse(url).netloc
                    entities.append(
                        Entity(
                            type="profile", value=url, label=site, url=url,
                            confidence=0.8, relation="profile_found",
                            metadata={
                                "username": target,
                                "site": site,
                                "http_status": normalized.get("http_status", ""),
                                **_sherlock_profile_metadata(profile, settings),
                            },
                        )
                    )
        except OSError:
            continue
    return entities


async def _run_sherlock(
    module: str, target: str, settings: Settings, *, profile: str = "standard"
) -> ModuleResult:
    binary = _cli_or_skip(module, settings)
    if isinstance(binary, ModuleResult):
        return binary
    timeout_by_profile = {
        "standard": settings.sherlock_timeout_seconds,
        "bellingcat": settings.sherlock_bellingcat_timeout_seconds,
        "hackers_arise": settings.sherlock_hackers_arise_timeout_seconds,
    }
    timeout = max(1, min(timeout_by_profile[profile], 300))
    with tempfile.TemporaryDirectory(prefix=f"dust-{module}-") as tmp:
        command = [
            binary, target, "--print-found", "--no-color",
            "--timeout", str(timeout),
        ]
        if profile in {"bellingcat", "hackers_arise"}:
            command.extend(["--csv", "--folderoutput", tmp])
        else:
            command.extend(["--output", str(Path(tmp) / "results.txt")])
        if profile == "bellingcat" and settings.sherlock_bellingcat_nsfw:
            command.append("--nsfw")
        # Without --nsfw, Sherlock's NSFW site list stays off (its default).
        if profile == "hackers_arise":
            for site in settings.sherlock_sites:
                command.extend(["--site", site])
            if settings.sherlock_proxy:
                # Environment-only; never hardcoded, logged or stored in results.
                command.extend(["--proxy", settings.sherlock_proxy])
        code, stdout, _stderr = await _run_cli(module, settings, command, cwd=tmp)
        entities: list[Entity] = []
        if profile in {"bellingcat", "hackers_arise"}:
            entities.extend(
                _sherlock_entities_from_csv(Path(tmp), target, settings, profile)
            )
        text = stdout
        for path in sorted(Path(tmp).rglob("*.txt"))[:20]:
            try:
                text += "\n" + path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
        metadata: dict[str, Any] = {
            "username": target,
            **_sherlock_profile_metadata(profile, settings),
        }
        entities.extend(
            Entity(
                type="profile", value=item.value, label=urlparse(item.value).netloc,
                url=item.value, confidence=0.75, relation="profile_found",
                metadata=dict(metadata),
            )
            for item in extract_entities_from_text(text)
            if item.type == "url"
        )
    if code != 0 and not entities:
        return _failed(f"{module} exited with code {code}")
    return _completed(entities, settings)


async def sherlock_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    return await _run_sherlock("sherlock", target, settings, profile="standard")


async def sherlock_bellingcat_adapter(
    target: str, target_type: str, settings: Settings
) -> ModuleResult:
    """Bellingcat Toolkit profile of the same official Sherlock CLI.

    This is not a different engine: it invokes sherlock-project/sherlock with
    --print-found, --no-color, --csv, a configurable timeout and NSFW off
    unless SHERLOCK_BELLINGCAT_NSFW=true.
    """
    return await _run_sherlock(
        "sherlock_bellingcat", target, settings, profile="bellingcat"
    )


async def sherlock_hackers_arise_adapter(
    target: str, target_type: str, settings: Settings
) -> ModuleResult:
    """Hackers Arise profile of the same official Sherlock CLI.

    This is not a different engine: it invokes sherlock-project/sherlock with
    --print-found, --no-color, --csv and a configurable timeout. Optional
    --site filters come from SHERLOCK_SITES and --proxy is added only when
    SHERLOCK_PROXY is defined in the environment.
    """
    return await _run_sherlock(
        "sherlock_hackers_arise", target, settings, profile="hackers_arise"
    )

async def holehe_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    binary = _cli_or_skip("holehe", settings)
    if isinstance(binary, ModuleResult):
        return binary
    code, stdout, _stderr = await _run_cli(
        "holehe",
        settings,
        [binary, target, "--only-used", "--no-color", "--no-password-recovery"],
    )
    entities: list[Entity] = []
    for line in stdout.splitlines():
        clean = re.sub(r"\x1b\[[0-9;]*m", "", line).strip()
        if "[+]" not in clean:
            continue
        site = clean.split("[+]", 1)[-1].strip(" :-\t")
        if not site or len(site) > 120:
            continue
        domain = site.lower().replace(" ", "")
        url = f"https://{domain}" if "." in domain else ""
        entities.append(
            Entity(
                type="account", value=site, label=site, url=url, confidence=0.75,
                relation="account_found", metadata={"email_domain": target.rsplit("@", 1)[-1]},
            )
        )
    if code != 0 and not entities:
        return _failed(f"holehe exited with code {code}")
    return _completed(entities, settings)


async def theharvester_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    binary = _cli_or_skip("theharvester", settings)
    if isinstance(binary, ModuleResult):
        return binary
    with tempfile.TemporaryDirectory(prefix="dust-harvester-") as tmp:
        report = Path(tmp) / "report"
        code, stdout, _stderr = await _run_cli(
            "theharvester",
            settings,
            [binary, "-d", target, "-b", "crtsh,certspotter,duckduckgo",
             "-l", "200", "-f", str(report)],
            cwd=tmp,
        )
        texts = [stdout]
        for path in Path(tmp).rglob("*"):
            if path.is_file() and path.stat().st_size <= 5 * 1024 * 1024:
                texts.append(path.read_text(encoding="utf-8", errors="replace"))
    entities = extract_entities_from_text("\n".join(texts), "theHarvester")
    for hostname in re.findall(r"\b(?:[a-z0-9-]+\.)+" + re.escape(target) + r"\b",
                               "\n".join(texts), flags=re.IGNORECASE):
        entities.append(Entity(type="subdomain", value=hostname.lower(), confidence=0.75,
                               relation="subdomain_of"))
    if code != 0 and not entities:
        return _failed(f"theHarvester exited with code {code}")
    return _completed(entities, settings)


async def subfinder_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    binary = _cli_or_skip("subfinder", settings)
    if isinstance(binary, ModuleResult):
        return binary
    code, stdout, _stderr = await _run_cli(
        "subfinder", settings, [binary, "-d", target, "-silent", "-json"]
    )
    entities: list[Entity] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
            host = str(item.get("host") or item.get("subdomain") or "")
            source = str(item.get("source") or "")
        except ValueError:
            host, source = line, ""
        if host:
            entities.append(Entity(type="subdomain", value=host.lower(), confidence=0.85,
                                   relation="subdomain_of",
                                   metadata={"source": source} if source else {}))
    if code != 0 and not entities:
        return _failed(f"subfinder exited with code {code}")
    return _completed(entities, settings)


async def photon_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    binary = _cli_or_skip("photon", settings)
    if isinstance(binary, ModuleResult):
        return binary
    url = target_url(target, target_type)
    with tempfile.TemporaryDirectory(prefix="dust-photon-") as tmp:
        output = Path(tmp) / "output"
        command = [binary, "-u", url, "-l", "2", "-t", "20", "-o", str(output),
                   "--export", "json"]
        if binary.endswith(".py"):
            command.insert(0, sys.executable)
        code, stdout, _stderr = await _run_cli("photon", settings, command, cwd=tmp)
        texts = [stdout]
        for path in Path(tmp).rglob("*"):
            if path.is_file() and path.stat().st_size <= 5 * 1024 * 1024:
                texts.append(path.read_text(encoding="utf-8", errors="replace"))
    entities = extract_entities_from_text("\n".join(texts), "Photon")
    host = target_host(target, target_type)
    if host:
        for hostname in re.findall(r"\b(?:[a-z0-9-]+\.)+" + re.escape(host) + r"\b",
                                   "\n".join(texts), flags=re.IGNORECASE):
            entities.append(Entity(type="subdomain", value=hostname.lower(), confidence=0.7,
                                   relation="subdomain_of"))
    if code != 0 and not entities:
        return _failed(f"photon exited with code {code}")
    return _completed(entities, settings)


async def nuclei_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    binary = _cli_or_skip("nuclei", settings)
    if isinstance(binary, ModuleResult):
        return binary
    url = target_url(target, target_type)
    code, stdout, _stderr = await _run_cli(
        "nuclei",
        settings,
        [binary, "-u", url, "-jsonl", "-silent", "-disable-update-check",
         "-rate-limit", "20", "-timeout", "10", "-retries", "0",
         "-severity", "info,low,medium,high,critical"],
    )
    entities: list[Entity] = []
    for line in stdout.splitlines():
        try:
            item = json.loads(line)
        except ValueError:
            continue
        info = item.get("info") or {}
        template = str(item.get("template-id") or item.get("templateID") or "nuclei-finding")
        matched = str(item.get("matched-at") or item.get("host") or url)
        severity = str(info.get("severity") or "info").lower()
        entities.append(
            Entity(
                type="vulnerability", value=f"{template} @ {matched}",
                label=str(info.get("name") or template), url=matched if matched.startswith("http") else "",
                confidence=0.85, severity=severity, relation="vulnerability_found",
                metadata={"template_id": template, "matcher": item.get("matcher-name", "")},
            )
        )
    if code != 0 and not entities:
        return _failed(f"nuclei exited with code {code}")
    return _completed(entities, settings)


async def trufflehog_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    parsed = urlparse(target)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or not (
        target.rstrip("/").endswith(".git") or host in {"github.com", "gitlab.com", "bitbucket.org"}
    ):
        return _skipped("requires an authorized Git repository URL")
    binary = _cli_or_skip("trufflehog", settings)
    if isinstance(binary, ModuleResult):
        return binary
    code, stdout, _stderr = await _run_cli(
        "trufflehog", settings, [binary, "git", target, "--json", "--no-update"]
    )
    entities: list[Entity] = []
    for line in stdout.splitlines():
        try:
            item = json.loads(line)
        except ValueError:
            continue
        detector = str(item.get("DetectorName") or item.get("detector_name") or "secret")
        verified = bool(item.get("Verified") or item.get("verified"))
        source = redact(item.get("SourceMetadata") or {})
        fingerprint = hashlib.sha256(
            json.dumps(source, sort_keys=True).encode() + detector.encode()
        ).hexdigest()[:16]
        entities.append(
            Entity(
                type="secret_finding", value=f"{detector}:{fingerprint}",
                label=f"{detector} secret finding (redacted)", confidence=0.95 if verified else 0.75,
                severity="critical" if verified else "high", relation="secret_found",
                metadata={"detector": detector, "verified": verified, "source": source,
                          "redacted": True},
            )
        )
    if code != 0 and not entities:
        return _failed(f"trufflehog exited with code {code}")
    return _completed(entities, settings)


_SPIDERFOOT_SENSITIVE = re.compile(
    r"(PASSWORD|SECRET|TOKEN|CREDENTIAL|PRIVATE_KEY|COOKIE|API_KEY)", re.IGNORECASE
)


async def spiderfoot_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    binary = _cli_or_skip("spiderfoot", settings)
    if isinstance(binary, ModuleResult):
        return binary
    command = [binary, "-s", target, "-u", "passive", "-o", "json", "-q"]
    if binary.endswith(".py"):
        command.insert(0, sys.executable)
    code, stdout, _stderr = await _run_cli("spiderfoot", settings, command)
    try:
        rows = json.loads(stdout) if stdout.strip() else []
    except ValueError:
        rows = []
    entities: list[Entity] = []
    type_map = {
        "EMAILADDR": "email", "IP_ADDRESS": "ip", "IPV6_ADDRESS": "ip",
        "INTERNET_NAME": "domain", "DOMAIN_NAME": "domain", "URL_FORM": "url",
        "URL_WEB": "url", "USERNAME": "username", "ACCOUNT_EXTERNAL_OWNED": "account",
    }
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        event_type = str(row.get("type") or "RESULT")
        data = str(row.get("data") or "")
        if not data:
            continue
        if _SPIDERFOOT_SENSITIVE.search(event_type):
            fingerprint = hashlib.sha256(data.encode()).hexdigest()[:16]
            entities.append(
                Entity(type="secret_finding", value=f"spiderfoot:{fingerprint}",
                       label="Sensitive SpiderFoot finding (redacted)", confidence=0.7,
                       severity="high", relation="secret_found",
                       metadata={"event_type": event_type, "redacted": True})
            )
            continue
        entities.append(
            Entity(
                type=type_map.get(event_type, "result"), value=data[:1000],
                label=data[:200], url=data if data.startswith(("http://", "https://")) else "",
                confidence=float(row.get("confidence") or 70) / 100,
                relation="found_by",
                metadata={"event_type": event_type, "module": row.get("module", ""),
                          "source": row.get("source", "")},
            )
        )
    if code != 0 and not entities:
        return _failed(f"spiderfoot exited with code {code}")
    return _completed(entities, settings)


async def exiftool_file(path: Path, filename: str, settings: Settings) -> ModuleResult:
    binary = _cli_or_skip("exiftool", settings)
    if isinstance(binary, ModuleResult):
        return binary
    code, stdout, _stderr = await _run_cli(
        "exiftool", settings, [binary, "-json", "-n", str(path)]
    )
    try:
        parsed = json.loads(stdout)
        metadata = parsed[0] if isinstance(parsed, list) and parsed else {}
    except (ValueError, IndexError):
        metadata = {}
    if code != 0 and not metadata:
        return _failed(f"exiftool exited with code {code}")
    entities: list[Entity] = []
    ignored = {"SourceFile", "Directory", "ThumbnailImage", "PreviewImage", "JpgFromRaw"}
    for key, value in metadata.items():
        if key in ignored or value in (None, "", []):
            continue
        text = str(value)
        if text.startswith("(Binary data"):
            continue
        entities.append(
            Entity(type="metadata", value=f"{key}: {text[:500]}", label=key,
                   confidence=0.95, relation="metadata_of",
                   metadata={"field": key, "filename": Path(filename).name})
        )
    lat = metadata.get("GPSLatitude")
    lng = metadata.get("GPSLongitude")
    if isinstance(lat, (int, float)) and isinstance(lng, (int, float)):
        entities.append(
            Entity(type="location", value=f"{lat},{lng}", label="GPS do arquivo",
                   confidence=0.95, severity="medium", relation="located_at",
                   metadata={"filename": Path(filename).name}, lat=float(lat), lng=float(lng))
        )
    return _completed(entities, settings)


async def whatsmyname_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    if _missing_key("whatsmyname", settings):
        return _skipped("no API key")
    status, data = await _http_json(
        "whatsmyname", settings, "GET",
        f"{settings.whatsmyname_api_url}/api/v1/search/{quote(target, safe='')}",
        headers={"X-API-KEY": settings.api_key("whatsmyname")},
    )
    if status != 200:
        return _http_error("whatsmyname", status)
    entities = _profile_entities_from_json([data], target)
    for item in _walk_dicts(data):
        site = item.get("site") or item.get("platform") or item.get("name")
        found = item.get("found") is True or str(item.get("status", "")).lower() in {
            "found", "claimed", "exists"
        }
        url = item.get("url") or item.get("profile_url")
        if found and site and isinstance(url, str):
            entities.append(Entity(type="profile", value=url, label=str(site), url=url,
                                   confidence=0.8, relation="profile_found",
                                   metadata={"site": str(site), "username": target}))
    return _completed(entities, settings)


async def hibp_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    if _missing_key("hibp", settings):
        return _skipped("no API key")
    status, data = await _http_json(
        "hibp", settings, "GET",
        f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(target, safe='')}",
        headers={"hibp-api-key": settings.api_key("hibp")},
        params={"truncateResponse": "false"},
    )
    if status == 404:
        return _completed([], settings)
    if status != 200:
        return _http_error("hibp", status)
    entities: list[Entity] = []
    for breach in data if isinstance(data, list) else []:
        if not isinstance(breach, dict):
            continue
        name = str(breach.get("Name") or breach.get("Title") or "breach")
        entities.append(
            Entity(
                type="breach", value=name, label=str(breach.get("Title") or name),
                confidence=0.95, severity="high", relation="exposed_in",
                metadata={
                    "domain": breach.get("Domain", ""),
                    "breach_date": breach.get("BreachDate", ""),
                    "pwn_count": breach.get("PwnCount"),
                    "data_classes": breach.get("DataClasses", []),
                    "is_verified": breach.get("IsVerified"),
                    "is_sensitive": breach.get("IsSensitive"),
                },
            )
        )
    return _completed(entities, settings)


async def intelx_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    if _missing_key("intelx", settings):
        return _skipped("no API key")
    headers = {"x-key": settings.api_key("intelx")}
    status, data = await _http_json(
        "intelx", settings, "POST", f"{settings.intelx_api_url}/intelligent/search",
        headers=headers,
        json_body={
            "term": target, "buckets": [], "lookuplevel": 0, "maxresults": 40,
            "timeout": 20, "datefrom": "", "dateto": "", "sort": 2,
            "media": 0, "terminate": [],
        },
    )
    if status != 200 or not isinstance(data, dict) or not data.get("id"):
        return _http_error("intelx", status if status != 200 else 502)
    search_id = str(data["id"])
    records: list[dict[str, Any]] = []
    for _ in range(6):
        await asyncio.sleep(1)
        status, result = await _http_json(
            "intelx", settings, "GET", f"{settings.intelx_api_url}/intelligent/search/result",
            headers=headers, params={"id": search_id, "limit": 40},
        )
        if status != 200:
            return _http_error("intelx", status)
        if isinstance(result, dict):
            records = [r for r in result.get("records", []) if isinstance(r, dict)]
            if result.get("status") in {1, 2} or records:
                break
    entities: list[Entity] = []
    for record in records:
        # Metadata only. Preview/content fields are deliberately never read or stored.
        system_id = str(record.get("systemid") or record.get("storageid") or "")
        name = str(record.get("name") or "indexed record")
        fingerprint = hashlib.sha256((system_id + name).encode()).hexdigest()[:16]
        entities.append(
            Entity(
                type="leak_record", value=f"intelx:{fingerprint}", label=name[:200],
                confidence=0.8, severity="medium", relation="indexed_in",
                metadata={
                    "bucket": record.get("bucket", ""),
                    "date": record.get("date", ""),
                    "media": record.get("media"),
                    "type": record.get("type"),
                    "size": record.get("size"),
                    "content_returned": False,
                },
            )
        )
    return _completed(entities, settings)


async def crtsh_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    status, data = await _http_json(
        "crtsh", settings, "GET", "https://crt.sh/",
        params={"q": target, "output": "json"},
    )
    if status != 200:
        return _http_error("crtsh", status)
    entities: list[Entity] = []
    for row in data if isinstance(data, list) else []:
        if not isinstance(row, dict):
            continue
        names = str(row.get("name_value") or "").splitlines()
        for name in names:
            host = name.strip().lstrip("*.").lower()
            if host == target or host.endswith(f".{target}"):
                entities.append(
                    Entity(type="subdomain", value=host, confidence=0.9,
                           relation="certificate_for",
                           metadata={"issuer": row.get("issuer_name", ""),
                                     "not_before": row.get("not_before", ""),
                                     "not_after": row.get("not_after", "")})
                )
    return _completed(entities, settings)


async def urlscan_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    if _missing_key("urlscan", settings):
        return _skipped("no API key")
    if target_type == "domain":
        query = f"domain:{target}"
    elif target_type == "ip":
        query = f"ip:{target}"
    else:
        query = f"page.url:\"{target}\""
    status, data = await _http_json(
        "urlscan", settings, "GET", "https://urlscan.io/api/v1/search/",
        headers={"API-Key": settings.api_key("urlscan")},
        params={"q": query, "size": 50},
    )
    if status != 200:
        return _http_error("urlscan", status)
    entities: list[Entity] = []
    results = data.get("results", []) if isinstance(data, dict) else []
    for result in results:
        if not isinstance(result, dict):
            continue
        page = result.get("page") or {}
        task = result.get("task") or {}
        url = str(page.get("url") or task.get("url") or "")
        if url:
            entities.append(
                Entity(type="url", value=url, label=str(page.get("domain") or url), url=url,
                       confidence=0.85, relation="indexed_scan",
                       metadata={"domain": page.get("domain", ""), "ip": page.get("ip", ""),
                                 "asn": page.get("asn", ""), "country": page.get("country", ""),
                                 "scan_time": task.get("time", "")})
            )
        if page.get("ip"):
            entities.append(Entity(type="ip", value=str(page["ip"]), confidence=0.85,
                                   relation="hosted_at",
                                   metadata={"domain": page.get("domain", ""),
                                             "asn": page.get("asn", "")},
                                   asn=str(page.get("asn", "")),
                                   country=str(page.get("country", ""))))
    return _completed(entities, settings)


async def shodan_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    if _missing_key("shodan", settings):
        return _skipped("no API key")
    key = settings.api_key("shodan")
    if target_type == "ip":
        status, data = await _http_json(
            "shodan", settings, "GET", f"https://api.shodan.io/shodan/host/{quote(target)}",
            params={"key": key},
        )
        if status == 404:
            return _completed([], settings)
        if status != 200 or not isinstance(data, dict):
            return _http_error("shodan", status)
        entities = [Entity(type="ip", value=target, confidence=0.95, relation="indexed_host",
                           metadata={"org": data.get("org", ""), "isp": data.get("isp", ""),
                                     "ports": data.get("ports", []),
                                     "hostnames": data.get("hostnames", []),
                                     "vulns": sorted((data.get("vulns") or {}).keys())
                                     if isinstance(data.get("vulns"), dict) else []},
                           lat=data.get("latitude"), lng=data.get("longitude"),
                           asn=str(data.get("asn", "")), country=str(data.get("country_name", "")),
                           city=str(data.get("city", "")))]
        for service in data.get("data", []) if isinstance(data.get("data"), list) else []:
            if isinstance(service, dict) and service.get("port"):
                entities.append(Entity(
                    type="service", value=f"{target}:{service['port']}/{service.get('transport', 'tcp')}",
                    label=str(service.get("product") or service.get("module") or "service"),
                    confidence=0.9, relation="exposes_service",
                    metadata={"port": service.get("port"), "transport": service.get("transport", ""),
                              "product": service.get("product", ""),
                              "version": service.get("version", "")}))
        return _completed(entities, settings)
    status, data = await _http_json(
        "shodan", settings, "GET", f"https://api.shodan.io/dns/domain/{quote(target)}",
        params={"key": key},
    )
    if status != 200 or not isinstance(data, dict):
        return _http_error("shodan", status)
    entities: list[Entity] = []
    for record in data.get("data", []) if isinstance(data.get("data"), list) else []:
        if not isinstance(record, dict):
            continue
        subdomain = str(record.get("subdomain") or "")
        host = f"{subdomain}.{target}" if subdomain else target
        entities.append(Entity(type="subdomain", value=host, confidence=0.85,
                               relation="dns_record",
                               metadata={"record_type": record.get("type", ""),
                                         "value": str(record.get("value", ""))[:500]}))
        if record.get("type") in {"A", "AAAA"} and record.get("value"):
            entities.append(Entity(type="ip", value=str(record["value"]), confidence=0.9,
                                   relation="resolves_to", metadata={"hostname": host}))
    return _completed(entities, settings)


async def censys_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    if _missing_key("censys", settings):
        return _skipped("no API key")
    auth = (settings.api_key("censys_id"), settings.api_key("censys_secret"))
    if target_type == "ip":
        status, data = await _http_json(
            "censys", settings, "GET", f"https://search.censys.io/api/v2/hosts/{quote(target)}",
            auth=auth,
        )
        if status == 404:
            return _completed([], settings)
        if status != 200 or not isinstance(data, dict):
            return _http_error("censys", status)
        result = data.get("result") or {}
        location = result.get("location") or {}
        autonomous = result.get("autonomous_system") or {}
        entities = [Entity(type="ip", value=target, confidence=0.95, relation="indexed_host",
                           metadata={"name": result.get("name", ""),
                                     "dns": redact(result.get("dns") or {})},
                           lat=location.get("latitude"), lng=location.get("longitude"),
                           asn=str(autonomous.get("asn", "")),
                           country=str(location.get("country", "")),
                           city=str(location.get("city", "")))]
        for service in result.get("services", []) if isinstance(result.get("services"), list) else []:
            if isinstance(service, dict) and service.get("port"):
                entities.append(Entity(
                    type="service", value=f"{target}:{service['port']}/{service.get('transport_protocol', 'tcp')}",
                    label=str(service.get("service_name") or "service"), confidence=0.9,
                    relation="exposes_service",
                    metadata={"port": service.get("port"),
                              "service": service.get("service_name", "")}))
        return _completed(entities, settings)
    status, data = await _http_json(
        "censys", settings, "POST", "https://search.censys.io/api/v2/hosts/search",
        auth=auth, json_body={"q": f"dns.names: {target}", "per_page": 25},
    )
    if status != 200 or not isinstance(data, dict):
        return _http_error("censys", status)
    entities = []
    hits = ((data.get("result") or {}).get("hits") or [])
    for hit in hits if isinstance(hits, list) else []:
        if isinstance(hit, dict) and hit.get("ip"):
            location = hit.get("location") or {}
            autonomous = hit.get("autonomous_system") or {}
            entities.append(Entity(type="ip", value=str(hit["ip"]), confidence=0.9,
                                   relation="hosts_domain",
                                   metadata={"dns_names": hit.get("dns", {}).get("names", [])
                                             if isinstance(hit.get("dns"), dict) else []},
                                   lat=location.get("latitude"), lng=location.get("longitude"),
                                   asn=str(autonomous.get("asn", "")),
                                   country=str(location.get("country", "")),
                                   city=str(location.get("city", ""))))
    return _completed(entities, settings)


async def abuseipdb_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    if _missing_key("abuseipdb", settings):
        return _skipped("no API key")
    status, data = await _http_json(
        "abuseipdb", settings, "GET", "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": settings.api_key("abuseipdb")},
        params={"ipAddress": target, "maxAgeInDays": 90},
    )
    if status != 200 or not isinstance(data, dict):
        return _http_error("abuseipdb", status)
    result = data.get("data") or {}
    score = int(result.get("abuseConfidenceScore") or 0)
    severity = "high" if score >= 75 else "medium" if score >= 25 else "info"
    return _completed([
        Entity(type="ip", value=target, confidence=0.95, severity=severity,
               relation="reputation_checked",
               metadata={"abuse_confidence_score": score,
                         "total_reports": result.get("totalReports"),
                         "isp": result.get("isp", ""), "domain": result.get("domain", ""),
                         "usage_type": result.get("usageType", ""),
                         "is_tor": result.get("isTor")},
               country=str(result.get("countryName") or result.get("countryCode") or ""))
    ], settings)


async def virustotal_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    if _missing_key("virustotal", settings):
        return _skipped("no API key")
    if target_type == "ip":
        path = f"ip_addresses/{quote(target)}"
    elif target_type == "domain":
        path = f"domains/{quote(target)}"
    else:
        url_id = __import__("base64").urlsafe_b64encode(target.encode()).decode().rstrip("=")
        path = f"urls/{url_id}"
    status, data = await _http_json(
        "virustotal", settings, "GET", f"https://www.virustotal.com/api/v3/{path}",
        headers={"x-apikey": settings.api_key("virustotal")},
    )
    if status == 404:
        return _completed([], settings)
    if status != 200 or not isinstance(data, dict):
        return _http_error("virustotal", status)
    attributes = ((data.get("data") or {}).get("attributes") or {})
    stats = attributes.get("last_analysis_stats") or {}
    malicious = int(stats.get("malicious") or 0)
    suspicious = int(stats.get("suspicious") or 0)
    severity = "high" if malicious else "medium" if suspicious else "info"
    entity_type = {"ip": "ip", "domain": "domain", "url": "url"}[target_type]
    entities = [Entity(type=entity_type, value=target, url=target if target_type == "url" else "",
                       confidence=0.95, severity=severity, relation="reputation_checked",
                       metadata={"reputation": attributes.get("reputation"),
                                 "last_analysis_stats": stats,
                                 "categories": attributes.get("categories", {}),
                                 "asn": attributes.get("asn", ""),
                                 "as_owner": attributes.get("as_owner", ""),
                                 "country": attributes.get("country", "")},
                       asn=str(attributes.get("asn", "")),
                       country=str(attributes.get("country", "")))]
    for record in attributes.get("last_dns_records", []) if isinstance(
        attributes.get("last_dns_records"), list
    ) else []:
        if isinstance(record, dict) and record.get("type") in {"A", "AAAA"}:
            entities.append(Entity(type="ip", value=str(record.get("value", "")),
                                   confidence=0.9, relation="resolves_to",
                                   metadata={"hostname": target}))
    return _completed(entities, settings)


async def blockchair_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    if _missing_key("blockchair", settings):
        return _skipped("no API key")
    chain = "ethereum" if target.startswith("0x") else "bitcoin"
    status, data = await _http_json(
        "blockchair", settings, "GET",
        f"https://api.blockchair.com/{chain}/dashboards/address/{quote(target)}",
        params={"key": settings.api_key("blockchair")},
    )
    if status != 200 or not isinstance(data, dict):
        return _http_error("blockchair", status)
    payload = ((data.get("data") or {}).get(target) or {})
    address = payload.get("address") or {}
    return _completed([
        Entity(type="wallet", value=target, confidence=0.95, relation="public_address",
               metadata={"chain": chain, "balance": address.get("balance"),
                         "received": address.get("received"), "spent": address.get("spent"),
                         "transaction_count": address.get("transaction_count"),
                         "first_seen": address.get("first_seen_receiving"),
                         "last_seen": address.get("last_seen_receiving")})
    ], settings)


async def etherscan_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    if _missing_key("etherscan", settings):
        return _skipped("no API key")
    if not target.startswith("0x"):
        return _skipped("requires an Ethereum address")
    base_params = {"chainid": 1, "address": target, "apikey": settings.api_key("etherscan")}
    status, balance_data = await _http_json(
        "etherscan", settings, "GET", "https://api.etherscan.io/v2/api",
        params={**base_params, "module": "account", "action": "balance", "tag": "latest"},
    )
    if status != 200 or not isinstance(balance_data, dict):
        return _http_error("etherscan", status)
    entities = [Entity(type="wallet", value=target, confidence=0.95,
                       relation="public_address",
                       metadata={"chain": "ethereum", "balance_wei": balance_data.get("result")})]
    status, tx_data = await _http_json(
        "etherscan", settings, "GET", "https://api.etherscan.io/v2/api",
        params={**base_params, "module": "account", "action": "txlist", "page": 1,
                "offset": 20, "sort": "desc"},
    )
    if status == 200 and isinstance(tx_data, dict) and isinstance(tx_data.get("result"), list):
        for tx in tx_data["result"]:
            if isinstance(tx, dict) and tx.get("hash"):
                entities.append(Entity(
                    type="transaction", value=str(tx["hash"]),
                    label=f"ETH tx {str(tx['hash'])[:12]}…", confidence=0.95,
                    relation="wallet_transaction",
                    metadata={"from": tx.get("from", ""), "to": tx.get("to", ""),
                              "value_wei": tx.get("value"), "timestamp": tx.get("timeStamp"),
                              "is_error": tx.get("isError")}))
    return _completed(entities, settings)


def _safe_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _str_list(value: Any, limit: int = 20) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item)[:200] for item in value[:limit] if item not in (None, "")]


async def wayback_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    query = f"*.{target}" if target_type == "domain" else target
    status, data = await _http_json(
        "wayback", settings, "GET", "https://web.archive.org/cdx/search/cdx",
        params={
            "url": query,
            "output": "json",
            "limit": 100,
            "collapse": "urlkey",
            "fl": "timestamp,original,statuscode,mimetype",
        },
    )
    if status != 200:
        return _http_error("wayback", status)
    entities: list[Entity] = []
    rows = data if isinstance(data, list) else []
    for row in rows:
        # CDX returns a header row followed by [timestamp, original, ...] rows.
        if not isinstance(row, list) or len(row) < 2 or row[0] == "timestamp":
            continue
        timestamp = str(row[0])
        original = str(row[1])
        if not original.startswith(("http://", "https://")):
            continue
        entities.append(
            Entity(
                type="url", value=original, label=original, url=original,
                confidence=0.9, relation="archived_snapshot",
                metadata={
                    "timestamp": timestamp,
                    "status_code": str(row[2]) if len(row) > 2 else "",
                    "mimetype": str(row[3]) if len(row) > 3 else "",
                    "archive_url": f"https://web.archive.org/web/{timestamp}/{original}",
                },
            )
        )
        if len(entities) >= 100:
            break
    return _completed(entities, settings)


async def github_profile_adapter(
    target: str, target_type: str, settings: Settings
) -> ModuleResult:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    # Optional token only raises the rate limit; the module works without it.
    token = settings.api_key("github")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    base = f"https://api.github.com/users/{quote(target, safe='')}"
    status, data = await _http_json("github_profile", settings, "GET", base, headers=headers)
    if status == 404:
        return _completed([], settings)
    if status != 200 or not isinstance(data, dict):
        return _http_error("github_profile", status)
    login = str(data.get("login") or target)
    profile_url = str(data.get("html_url") or f"https://github.com/{login}")
    entities = [
        Entity(
            type="profile", value=profile_url,
            label=str(data.get("name") or login), url=profile_url,
            confidence=0.95, relation="profile_found",
            metadata={
                "username": login,
                "account_type": data.get("type", ""),
                "company": data.get("company") or "",
                "location": data.get("location") or "",
                "blog": data.get("blog") or "",
                "bio": str(data.get("bio") or "")[:500],
                "public_repos": data.get("public_repos"),
                "followers": data.get("followers"),
                "following": data.get("following"),
                "created_at": data.get("created_at", ""),
            },
        )
    ]
    status, orgs = await _http_json(
        "github_profile", settings, "GET", f"{base}/orgs", headers=headers
    )
    if status == 200 and isinstance(orgs, list):
        for org in orgs[:50]:
            if not isinstance(org, dict) or not org.get("login"):
                continue
            org_login = str(org["login"])
            org_url = str(org.get("html_url") or f"https://github.com/{org_login}")
            entities.append(
                Entity(type="org", value=org_login, label=org_login, url=org_url,
                       confidence=0.9, relation="member_of",
                       metadata={"description": str(org.get("description") or "")[:500]})
            )
    status, repos = await _http_json(
        "github_profile", settings, "GET", f"{base}/repos", headers=headers,
        params={"sort": "updated", "per_page": 10, "type": "owner"},
    )
    if status == 200 and isinstance(repos, list):
        for repo in repos[:10]:
            if not isinstance(repo, dict) or not repo.get("full_name"):
                continue
            repo_url = str(repo.get("html_url") or "")
            entities.append(
                Entity(
                    type="repository", value=str(repo["full_name"]),
                    label=str(repo.get("name") or repo["full_name"]), url=repo_url,
                    confidence=0.9, relation="owns_repository",
                    metadata={
                        "description": str(repo.get("description") or "")[:500],
                        "language": repo.get("language") or "",
                        "stars": repo.get("stargazers_count"),
                        "forks": repo.get("forks_count"),
                        "is_fork": bool(repo.get("fork")),
                        "updated_at": repo.get("updated_at", ""),
                    },
                )
            )
    return _completed(entities, settings)


async def gravatar_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    email_hash = hashlib.sha256(target.strip().lower().encode()).hexdigest()
    status, data = await _http_json(
        "gravatar", settings, "GET", f"https://gravatar.com/{email_hash}.json"
    )
    if status == 404:
        return _completed([], settings)
    if status != 200 or not isinstance(data, dict):
        return _http_error("gravatar", status)
    entries = data.get("entry")
    entry = entries[0] if isinstance(entries, list) and entries else {}
    if not isinstance(entry, dict) or not entry:
        return _completed([], settings)
    username = str(entry.get("preferredUsername") or "")
    profile_url = str(entry.get("profileUrl") or f"https://gravatar.com/{username}")
    entities = [
        Entity(
            type="profile", value=profile_url,
            label=str(entry.get("displayName") or username or "Gravatar"),
            url=profile_url, confidence=0.9, relation="profile_found",
            metadata={
                "username": username,
                "location": entry.get("currentLocation") or "",
                "about": str(entry.get("aboutMe") or "")[:500],
                "avatar_url": entry.get("thumbnailUrl") or "",
            },
        )
    ]
    accounts = entry.get("accounts")
    for account in accounts if isinstance(accounts, list) else []:
        if not isinstance(account, dict) or not account.get("url"):
            continue
        account_url = str(account["url"])
        entities.append(
            Entity(
                type="account", value=account_url,
                label=str(account.get("shortname") or account_url), url=account_url,
                confidence=0.85, relation="linked_account",
                metadata={
                    "service": account.get("shortname", ""),
                    "username": account.get("username", ""),
                    "verified": bool(account.get("verified")),
                },
            )
        )
    return _completed(entities, settings)


async def blockstream_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    if target.startswith("0x"):
        return _skipped("requires a Bitcoin address (Ethereum not supported)")
    status, data = await _http_json(
        "blockstream", settings, "GET",
        f"https://blockstream.info/api/address/{quote(target, safe='')}",
    )
    if status != 200 or not isinstance(data, dict):
        return _http_error("blockstream", status)
    chain_stats = data.get("chain_stats") or {}
    mempool_stats = data.get("mempool_stats") or {}
    funded = _safe_int(chain_stats.get("funded_txo_sum")) or 0
    spent = _safe_int(chain_stats.get("spent_txo_sum")) or 0
    balance_sats = funded - spent
    return _completed([
        Entity(
            type="wallet", value=target, confidence=0.95, relation="public_address",
            metadata={
                "chain": "bitcoin",
                "balance_sats": balance_sats,
                "balance_btc": balance_sats / 100_000_000,
                "received_sats": funded,
                "spent_sats": spent,
                "transaction_count": chain_stats.get("tx_count"),
                "mempool_transaction_count": mempool_stats.get("tx_count"),
            },
        )
    ], settings)


async def urlhaus_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    if target_type == "url":
        endpoint, form = "url", {"url": target}
    else:
        endpoint, form = "host", {"host": target}
    status, data = await _http_json(
        "urlhaus", settings, "POST",
        f"https://urlhaus-api.abuse.ch/v1/{endpoint}/", form_body=form,
    )
    if status != 200 or not isinstance(data, dict):
        return _http_error("urlhaus", status)
    if data.get("query_status") in {"no_results", "invalid_host", "invalid_url"}:
        return _completed([], settings)
    entities: list[Entity] = []
    rows = data.get("urls")
    if isinstance(rows, list):
        for row in rows[:100]:
            if not isinstance(row, dict) or not row.get("url"):
                continue
            malicious_url = str(row["url"])
            entities.append(
                Entity(
                    type="url", value=malicious_url, label=malicious_url,
                    url=malicious_url, confidence=0.95, severity="high",
                    relation="malicious_url_listed",
                    metadata={
                        "threat": row.get("threat", ""),
                        "url_status": row.get("url_status", ""),
                        "tags": _str_list(row.get("tags")),
                        "date_added": row.get("date_added", ""),
                        "reporter": row.get("reporter", ""),
                    },
                )
            )
    elif data.get("url"):
        # Single-URL lookup shape.
        malicious_url = str(data["url"])
        entities.append(
            Entity(
                type="url", value=malicious_url, label=malicious_url,
                url=malicious_url, confidence=0.95, severity="high",
                relation="malicious_url_listed",
                metadata={
                    "threat": data.get("threat", ""),
                    "url_status": data.get("url_status", ""),
                    "tags": _str_list(data.get("tags")),
                    "date_added": data.get("date_added", ""),
                    "host": data.get("host", ""),
                },
            )
        )
    return _completed(entities, settings)


async def certspotter_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    status, data = await _http_json(
        "certspotter", settings, "GET", "https://api.certspotter.com/v1/issuances",
        params={"domain": target, "include_subdomains": "true", "expand": "dns_names"},
    )
    if status != 200:
        return _http_error("certspotter", status)
    entities: list[Entity] = []
    for issuance in data if isinstance(data, list) else []:
        if not isinstance(issuance, dict):
            continue
        issuer = issuance.get("issuer") or {}
        for name in _str_list(issuance.get("dns_names"), limit=100):
            host = name.strip().lstrip("*.").lower()
            if host == target or host.endswith(f".{target}"):
                entities.append(
                    Entity(
                        type="subdomain", value=host, confidence=0.9,
                        relation="certificate_for",
                        metadata={
                            "issuer": issuer.get("name", "") if isinstance(issuer, dict) else "",
                            "not_before": issuance.get("not_before", ""),
                            "not_after": issuance.get("not_after", ""),
                        },
                    )
                )
    return _completed(entities, settings)


async def emailrep_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    if _missing_key("emailrep", settings):
        return _skipped("no API key")
    status, data = await _http_json(
        "emailrep", settings, "GET",
        f"https://emailrep.io/{quote(target, safe='')}",
        headers={"Key": settings.api_key("emailrep")},
    )
    if status == 404:
        return _completed([], settings)
    if status != 200 or not isinstance(data, dict):
        return _http_error("emailrep", status)
    details = data.get("details") or {}
    if not isinstance(details, dict):
        details = {}
    reputation = str(data.get("reputation") or "").lower()
    suspicious = bool(data.get("suspicious"))
    severity = "high" if suspicious or reputation == "low" else "info"
    # Reputation flags only; leaked content is never requested or stored.
    return _completed([
        Entity(
            type="email", value=target, confidence=0.9, severity=severity,
            relation="reputation_checked",
            metadata={
                "reputation": reputation,
                "suspicious": suspicious,
                "references": data.get("references"),
                "blacklisted": bool(details.get("blacklisted")),
                "malicious_activity": bool(details.get("malicious_activity")),
                "credentials_leaked": bool(details.get("credentials_leaked")),
                "data_breach": bool(details.get("data_breach")),
                "domain_exists": bool(details.get("domain_exists")),
                "domain_reputation": details.get("domain_reputation", ""),
                "new_domain": bool(details.get("new_domain")),
                "spam": bool(details.get("spam")),
                "free_provider": bool(details.get("free_provider")),
                "profiles": _str_list(details.get("profiles")),
            },
        )
    ], settings)


async def otx_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    if _missing_key("otx", settings):
        return _skipped("no API key")
    indicator_type = {"domain": "domain", "url": "url"}.get(target_type)
    if indicator_type is None:
        indicator_type = "IPv6" if ":" in target else "IPv4"
    status, data = await _http_json(
        "otx", settings, "GET",
        "https://otx.alienvault.com/api/v1/indicators/"
        f"{indicator_type}/{quote(target, safe='')}/general",
        headers={"X-OTX-API-KEY": settings.api_key("otx")},
    )
    if status == 404:
        return _completed([], settings)
    if status != 200 or not isinstance(data, dict):
        return _http_error("otx", status)
    pulse_info = data.get("pulse_info") or {}
    pulses = pulse_info.get("pulses") if isinstance(pulse_info, dict) else []
    pulse_count = _safe_int(pulse_info.get("count")) if isinstance(pulse_info, dict) else None
    if pulse_count is None:
        pulse_count = len(pulses) if isinstance(pulses, list) else 0
    entity_type = {"domain": "domain", "ip": "ip", "url": "url"}[target_type]
    entities = [
        Entity(
            type=entity_type, value=target,
            url=target if target_type == "url" else "",
            confidence=0.9, severity="high" if pulse_count else "info",
            relation="reputation_checked",
            metadata={
                "pulse_count": pulse_count,
                "reputation": data.get("reputation"),
                "indicator_type": data.get("type", indicator_type),
            },
        )
    ]
    for pulse in pulses[:20] if isinstance(pulses, list) else []:
        if not isinstance(pulse, dict) or not pulse.get("name"):
            continue
        entities.append(
            Entity(
                type="pulse", value=str(pulse["name"])[:200],
                label=str(pulse["name"])[:200], confidence=0.85,
                severity="medium", relation="reported_in_pulse",
                metadata={
                    "description": str(pulse.get("description") or "")[:500],
                    "tags": _str_list(pulse.get("tags")),
                    "adversary": pulse.get("adversary") or "",
                    "created": pulse.get("created", ""),
                    "modified": pulse.get("modified", ""),
                },
            )
        )
    return _completed(entities, settings)


async def greynoise_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    if _missing_key("greynoise", settings):
        return _skipped("no API key")
    status, data = await _http_json(
        "greynoise", settings, "GET",
        f"https://api.greynoise.io/v3/community/{quote(target, safe='')}",
        headers={"key": settings.api_key("greynoise")},
    )
    if status == 404:
        return _completed([], settings)
    if status != 200 or not isinstance(data, dict):
        return _http_error("greynoise", status)
    classification = str(data.get("classification") or "unknown").lower()
    severity = {
        "malicious": "high",
        "suspicious": "medium",
    }.get(classification, "info")
    return _completed([
        Entity(
            type="ip", value=target, confidence=0.9, severity=severity,
            relation="reputation_checked",
            metadata={
                "classification": classification,
                "noise": bool(data.get("noise")),
                "riot": bool(data.get("riot")),
                "name": data.get("name") or "",
                "last_seen": data.get("last_seen") or "",
                "message": str(data.get("message") or "")[:200],
            },
        )
    ], settings)


async def ipinfo_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    if _missing_key("ipinfo", settings):
        return _skipped("no API key")
    status, data = await _http_json(
        "ipinfo", settings, "GET",
        f"https://ipinfo.io/{quote(target, safe='')}/json",
        params={"token": settings.api_key("ipinfo")},
    )
    if status != 200 or not isinstance(data, dict):
        return _http_error("ipinfo", status)
    asn = ""
    org = str(data.get("org") or "")
    asn_info = data.get("asn")
    if isinstance(asn_info, dict) and asn_info.get("asn"):
        asn = str(asn_info["asn"])
    elif org.startswith("AS"):
        asn = org.split(" ", 1)[0]
    lat = lng = None
    loc = str(data.get("loc") or "")
    if "," in loc:
        try:
            lat_text, lng_text = loc.split(",", 1)
            lat, lng = float(lat_text), float(lng_text)
        except ValueError:
            lat = lng = None
    privacy = data.get("privacy")
    return _completed([
        Entity(
            type="ip", value=target, confidence=0.95, relation="geolocated",
            metadata={
                "hostname": data.get("hostname") or "",
                "org": org,
                "region": data.get("region") or "",
                "timezone": data.get("timezone") or "",
                "bogon": bool(data.get("bogon")),
                "privacy": {
                    key: bool(privacy.get(key))
                    for key in ("vpn", "proxy", "tor", "relay", "hosting")
                } if isinstance(privacy, dict) else {},
            },
            lat=lat, lng=lng, asn=asn,
            country=str(data.get("country") or ""),
            city=str(data.get("city") or ""),
        )
    ], settings)


async def securitytrails_adapter(
    target: str, target_type: str, settings: Settings
) -> ModuleResult:
    if _missing_key("securitytrails", settings):
        return _skipped("no API key")
    status, data = await _http_json(
        "securitytrails", settings, "GET",
        f"https://api.securitytrails.com/v1/domain/{quote(target, safe='')}/subdomains",
        headers={"APIKEY": settings.api_key("securitytrails")},
        params={"children_only": "false", "include_inactive": "false"},
    )
    if status != 200 or not isinstance(data, dict):
        return _http_error("securitytrails", status)
    entities: list[Entity] = []
    for label in _str_list(data.get("subdomains"), limit=500):
        host = label.strip().lower().rstrip(".")
        if not host:
            continue
        if host != target and not host.endswith(f".{target}"):
            host = f"{host}.{target}"
        entities.append(
            Entity(type="subdomain", value=host, confidence=0.9,
                   relation="subdomain_of", metadata={"source": "securitytrails"})
        )
    return _completed(entities, settings)


def _subdomain_entities(hosts: list[str], target: str, confidence: float) -> list[Entity]:
    entities: list[Entity] = []
    for host in hosts:
        clean = host.strip().strip(".").lower()
        if clean == target or clean.endswith(f".{target}"):
            entities.append(
                Entity(type="subdomain", value=clean, confidence=confidence,
                       relation="subdomain_of")
            )
    return entities


async def assetfinder_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    binary = _cli_or_skip("assetfinder", settings)
    if isinstance(binary, ModuleResult):
        return binary
    code, stdout, _stderr = await _run_cli(
        "assetfinder", settings, [binary, "--subs-only", target]
    )
    entities = _subdomain_entities(stdout.splitlines(), target, 0.85)
    if code != 0 and not entities:
        return _failed(f"assetfinder exited with code {code}")
    return _completed(entities, settings)


async def amass_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    binary = _cli_or_skip("amass", settings)
    if isinstance(binary, ModuleResult):
        return binary
    # Passive only: no DNS brute force or active probing of the target.
    code, stdout, _stderr = await _run_cli(
        "amass", settings,
        [binary, "enum", "-passive", "-silent", "-d", target, "-timeout", "5"],
    )
    hosts = re.findall(
        r"\b(?:[a-z0-9-]+\.)+" + re.escape(target) + r"\b", stdout, flags=re.IGNORECASE
    )
    hosts.append(target)
    entities = _subdomain_entities(hosts, target, 0.85)
    if code != 0 and not entities:
        return _failed(f"amass exited with code {code}")
    return _completed(entities, settings)


async def gau_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    binary = _cli_or_skip("gau", settings)
    if isinstance(binary, ModuleResult):
        return binary
    host = target_host(target, target_type)
    if not host:
        return _skipped("requires a domain or URL target")
    command = [binary, "--threads", "5"]
    if target_type == "domain":
        command.append("--subs")
    command.append(host)
    code, stdout, _stderr = await _run_cli("gau", settings, command)
    entities: list[Entity] = []
    for line in stdout.splitlines()[:1000]:
        url = line.strip()
        if url.startswith(("http://", "https://")):
            entities.append(
                Entity(type="url", value=url, label=url, url=url, confidence=0.8,
                       relation="archived_url", metadata={"host": host})
            )
    if code != 0 and not entities:
        return _failed(f"gau exited with code {code}")
    return _completed(entities, settings)


async def httpx_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    binary = _cli_or_skip("httpx", settings)
    if isinstance(binary, ModuleResult):
        return binary
    url = target_url(target, target_type)
    code, stdout, _stderr = await _run_cli(
        "httpx", settings,
        [binary, "-u", url, "-json", "-silent", "-status-code", "-title",
         "-tech-detect", "-web-server", "-ip", "-timeout", "10", "-retries", "0",
         "-no-color"],
    )
    entities: list[Entity] = []
    for line in stdout.splitlines():
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if not isinstance(item, dict):
            continue
        probed_url = str(item.get("url") or url)
        status_code = _safe_int(item.get("status_code") or item.get("status-code"))
        entities.append(
            Entity(
                type="url", value=probed_url,
                label=str(item.get("title") or probed_url)[:200], url=probed_url,
                confidence=0.9, relation="http_probed",
                metadata={
                    "status_code": status_code,
                    "title": str(item.get("title") or "")[:500],
                    "technologies": _str_list(item.get("technologies") or item.get("tech")),
                    "webserver": item.get("webserver") or item.get("web-server") or "",
                    "content_length": _safe_int(item.get("content_length")),
                    "scheme": item.get("scheme", ""),
                },
            )
        )
        host_ip = str(item.get("host") or "")
        if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host_ip):
            entities.append(
                Entity(type="ip", value=host_ip, confidence=0.9,
                       relation="resolves_to",
                       metadata={"hostname": target_host(target, target_type)})
            )
    if code != 0 and not entities:
        return _failed(f"httpx exited with code {code}")
    return _completed(entities, settings)


async def exiftool_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    return _skipped("requires file upload")


async def phoneinfoga_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    binary = _cli_or_skip("phoneinfoga", settings)
    if isinstance(binary, ModuleResult):
        return binary
    # O ambiente do CLI é mínimo (sem chaves): os scanners autenticados do
    # PhoneInfoga ficam desligados; Numverify/Twilio são módulos próprios.
    code, stdout, _stderr = await _run_cli(
        "phoneinfoga", settings, [binary, "scan", "-n", target]
    )
    metadata: dict[str, Any] = {}
    fields = {
        "country": ("country", "país", "pais"),
        "carrier": ("carrier", "operadora"),
        "line_type": ("line type", "type", "tipo de linha"),
        "valid": ("valid", "válido", "valido"),
        "international_format": ("international", "internacional"),
        "local_format": ("local",),
        "e164": ("e164",),
        "location": ("location", "localização", "localizacao"),
    }
    entities: list[Entity] = []
    for line in stdout.splitlines():
        clean = re.sub(r"\x1b\[[0-9;]*m", "", line).strip(" \t-•*")
        if ":" in clean:
            label, _, value = clean.partition(":")
            label_key = label.strip().lower()
            value = value.strip()
            for field, aliases in fields.items():
                if value and label_key in aliases and field not in metadata:
                    metadata[field] = value[:200]
        for url in re.findall(r"https?://[^\s)\"]+", clean):
            entities.append(
                Entity(type="url", value=url, label=url, url=url, confidence=0.6,
                       relation="search_link")
            )
    if code != 0 and not metadata and not entities:
        return _failed(f"phoneinfoga exited with code {code}")
    entities.insert(
        0,
        Entity(type="phone", value=target, confidence=0.85,
               relation="phone_checked", metadata=metadata,
               country=str(metadata.get("country") or "")),
    )
    return _completed(entities, settings)


async def numverify_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    if _missing_key("numverify", settings):
        return _skipped("no API key")
    status, data = await _http_json(
        "numverify", settings, "GET", "https://apilayer.net/api/validate",
        params={"access_key": settings.api_key("numverify"),
                "number": target.lstrip("+"), "format": 1},
    )
    if status != 200 or not isinstance(data, dict):
        return _http_error("numverify", status)
    if data.get("success") is False:
        return _failed("numverify rejected the request")
    valid = bool(data.get("valid"))
    return _completed([
        Entity(
            type="phone", value=target, confidence=0.95,
            severity="info" if valid else "medium",
            relation="phone_checked",
            metadata={
                "valid": valid,
                "country_name": data.get("country_name") or "",
                "country_code": data.get("country_code") or "",
                "country_prefix": data.get("country_prefix") or "",
                "location": data.get("location") or "",
                "carrier": data.get("carrier") or "",
                "line_type": data.get("line_type") or "",
                "international_format": data.get("international_format") or "",
                "local_format": data.get("local_format") or "",
            },
            country=str(data.get("country_name") or ""),
            city=str(data.get("location") or ""),
        )
    ], settings)


async def twilio_lookup_adapter(target: str, target_type: str, settings: Settings) -> ModuleResult:
    if _missing_key("twilio_lookup", settings):
        return _skipped("no API key")
    status, data = await _http_json(
        "twilio_lookup", settings, "GET",
        f"https://lookups.twilio.com/v2/PhoneNumbers/{quote(target, safe='')}",
        params={"Fields": "line_type_intelligence"},
        auth=(settings.api_key("twilio_sid"), settings.api_key("twilio_token")),
    )
    if status == 404:
        return _completed([], settings)
    if status != 200 or not isinstance(data, dict):
        return _http_error("twilio_lookup", status)
    line = data.get("line_type_intelligence") or {}
    if not isinstance(line, dict):
        line = {}
    valid = bool(data.get("valid"))
    return _completed([
        Entity(
            type="phone", value=target, confidence=0.95,
            severity="info" if valid else "medium",
            relation="phone_checked",
            metadata={
                "valid": valid,
                "country_code": data.get("country_code") or "",
                "national_format": data.get("national_format") or "",
                "carrier": line.get("carrier_name") or "",
                "line_type": line.get("type") or "",
                "mobile_country_code": line.get("mobile_country_code") or "",
                "mobile_network_code": line.get("mobile_network_code") or "",
                "line_error_code": line.get("error_code"),
            },
            country=str(data.get("country_code") or ""),
        )
    ], settings)


# ---------------------------------------------------------------------------
# Empresas (prospecção): OpenStreetMap + avaliação do site
# ---------------------------------------------------------------------------

# Cache curto em memória: osm_companies e company_website rodam no mesmo scan
# e reaproveitam a mesma busca OSM em vez de consultar Nominatim/Overpass 2x.
_company_cache: dict[str, tuple[float, list[dict[str, Any]]]] = {}
_company_cache_lock = asyncio.Lock()
_COMPANY_CACHE_TTL = 3600.0
_COMPANY_SITE_LIMIT = 20


async def _search_companies(
    target: str, settings: Settings
) -> list[dict[str, Any]] | ModuleResult:
    parsed = parse_company_query(target)
    if not parsed:
        return _skipped("use o formato: empresas: <segmento> em <cidade>")
    segment, city = parsed
    cache_key = (
        f"{segment.lower()}|{city.lower()}|"
        f"{settings.company_search_radius_m}|{settings.company_search_limit}"
    )
    async with _company_cache_lock:
        cached = _company_cache.get(cache_key)
        if cached and time.monotonic() - cached[0] < _COMPANY_CACHE_TTL:
            return [dict(company) for company in cached[1]]

    query_city = city if "brasil" in city.lower() else f"{city}, Brasil"
    status, data = await _http_json(
        "nominatim",
        settings,
        "GET",
        "https://nominatim.openstreetmap.org/search",
        headers={"Accept-Language": "pt-BR"},
        params={"q": query_city, "format": "jsonv2", "limit": 1},
    )
    if status != 200:
        return _http_error("nominatim", status)
    if not isinstance(data, list) or not data or not isinstance(data[0], dict):
        return _failed(f"cidade não encontrada no OpenStreetMap: {city}")
    try:
        lat = float(data[0]["lat"])
        lng = float(data[0]["lon"])
    except (KeyError, TypeError, ValueError):
        return _failed(f"cidade não encontrada no OpenStreetMap: {city}")

    overpass_query = build_overpass_query(
        segment,
        lat,
        lng,
        settings.company_search_radius_m,
        settings.company_search_limit,
    )
    status, data = await _http_json(
        "overpass",
        settings,
        "POST",
        "https://overpass-api.de/api/interpreter",
        form_body={"data": overpass_query},
    )
    if status != 200:
        return _http_error("overpass", status)
    elements = data.get("elements", []) if isinstance(data, dict) else []
    companies: list[dict[str, Any]] = []
    seen: set[tuple[str, Any]] = set()
    for element in elements if isinstance(elements, list) else []:
        if not isinstance(element, dict):
            continue
        company = company_from_element(element)
        if not company:
            continue
        key = (str(company["osm_type"]), company["osm_id"])
        if key in seen:
            continue
        seen.add(key)
        companies.append(company)
    async with _company_cache_lock:
        _company_cache[cache_key] = (time.monotonic(), companies)
    return [dict(company) for company in companies]


def _company_entity(
    company: dict[str, Any],
    *,
    segment: str,
    city: str,
    site: dict[str, Any] | None = None,
    evaluated: bool = False,
) -> Entity:
    metadata = company_metadata(
        company, segment=segment, city=city, site=site, evaluated=evaluated
    )
    return Entity(
        type="company",
        value=f"{company['name']} ({company['osm_type']}/{company['osm_id']})",
        label=str(company["name"]),
        url=str(company.get("website") or company.get("osm_url") or ""),
        confidence=0.9,
        relation="company_found",
        metadata=metadata,
        lat=float(company["lat"]),
        lng=float(company["lng"]),
        city=city,
    )


def _sort_by_opportunity(entities: list[Entity]) -> list[Entity]:
    return sorted(
        entities,
        key=lambda entity: -int(entity.metadata.get("opportunity_score") or 0),
    )


async def osm_companies_adapter(
    target: str, target_type: str, settings: Settings
) -> ModuleResult:
    parsed = parse_company_query(target)
    if not parsed:
        return _skipped("use o formato: empresas: <segmento> em <cidade>")
    segment, city = parsed
    companies = await _search_companies(target, settings)
    if isinstance(companies, ModuleResult):
        return companies
    entities = [
        _company_entity(company, segment=segment, city=city)
        for company in companies
    ]
    return _completed(_sort_by_opportunity(entities), settings)


async def _host_resolves_public(hostname: str) -> bool:
    if not is_public_host(hostname):
        return False
    try:
        infos = await asyncio.wait_for(
            asyncio.to_thread(
                socket.getaddrinfo, hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM
            ),
            timeout=5,
        )
    except (OSError, UnicodeError, TimeoutError):
        return False
    addresses = {str(info[4][0]) for info in infos}
    if not addresses:
        return False
    for address in addresses:
        try:
            if not ipaddress.ip_address(address).is_global:
                return False
        except ValueError:
            return False
    return True


async def _fetch_company_homepage(
    website: str, settings: Settings
) -> dict[str, Any]:
    """Busca só a home, com validação de host público a cada redirect."""
    url = website
    timeout = min(float(settings.http_timeout_seconds), 10.0)
    started = time.monotonic()
    for _ in range(4):
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        if parsed.scheme not in {"http", "https"} or not await _host_resolves_public(
            hostname
        ):
            return {"website_error": "host não público ou inválido"}
        try:
            async with httpx.AsyncClient(
                timeout=timeout,
                follow_redirects=False,
                trust_env=False,
                proxy=settings.http_proxy_url or None,
                verify=settings.http_ca_bundle or True,
            ) as client, client.stream(
                "GET",
                url,
                headers={
                    "User-Agent": "DustPanel/0.1 private-osint",
                    "Accept": "text/html,application/xhtml+xml",
                    "Accept-Language": "pt-BR",
                },
            ) as response:
                if response.status_code in {301, 302, 303, 307, 308}:
                    location = response.headers.get("location", "")
                    if not location:
                        break
                    url = str(httpx.URL(url).join(location))
                    continue
                body = b""
                async for chunk in response.aiter_bytes():
                    body += chunk
                    if len(body) >= 512 * 1024:
                        break
                elapsed_ms = int((time.monotonic() - started) * 1000)
                page = body.decode(
                    response.encoding or "utf-8", errors="replace"
                )
                site = analyze_homepage(page, url)
                site.update(
                    {
                        "website_status": response.status_code,
                        "website_https": urlparse(url).scheme == "https",
                        "website_response_ms": elapsed_ms,
                        "website_size_bytes": len(body),
                    }
                )
                if response.status_code >= 400:
                    site["website_error"] = f"HTTP {response.status_code}"
                return site
        except httpx.HTTPError as exc:
            return {
                "website_error": f"não respondeu ({type(exc).__name__})",
                "website_https": urlparse(url).scheme == "https",
                "website_response_ms": int((time.monotonic() - started) * 1000),
            }
    return {"website_error": "redirects demais"}


async def company_website_adapter(
    target: str, target_type: str, settings: Settings
) -> ModuleResult:
    parsed = parse_company_query(target)
    if not parsed:
        return _skipped("use o formato: empresas: <segmento> em <cidade>")
    segment, city = parsed
    companies = await _search_companies(target, settings)
    if isinstance(companies, ModuleResult):
        return companies

    semaphore = asyncio.Semaphore(5)

    async def evaluate(company: dict[str, Any]) -> Entity:
        website = str(company.get("website") or "")
        if not website:
            return _company_entity(company, segment=segment, city=city)
        async with semaphore:
            site = await _fetch_company_homepage(website, settings)
        return _company_entity(
            company, segment=segment, city=city, site=site, evaluated=True
        )

    with_site = [c for c in companies if c.get("website")][:_COMPANY_SITE_LIMIT]
    evaluated_ids = {(c["osm_type"], c["osm_id"]) for c in with_site}
    entities = list(await asyncio.gather(*(evaluate(c) for c in with_site)))
    for company in companies:
        if (company["osm_type"], company["osm_id"]) not in evaluated_ids:
            entities.append(_company_entity(company, segment=segment, city=city))
    return _completed(_sort_by_opportunity(entities), settings)


ADAPTERS: dict[str, Adapter] = {
    "maigret": maigret_adapter,
    "sherlock": sherlock_adapter,
    "sherlock_bellingcat": sherlock_bellingcat_adapter,
    "sherlock_hackers_arise": sherlock_hackers_arise_adapter,
    "whatsmyname": whatsmyname_adapter,
    "holehe": holehe_adapter,
    "hibp": hibp_adapter,
    "intelx": intelx_adapter,
    "theharvester": theharvester_adapter,
    "subfinder": subfinder_adapter,
    "crtsh": crtsh_adapter,
    "urlscan": urlscan_adapter,
    "photon": photon_adapter,
    "shodan": shodan_adapter,
    "censys": censys_adapter,
    "abuseipdb": abuseipdb_adapter,
    "virustotal": virustotal_adapter,
    "nuclei": nuclei_adapter,
    "trufflehog": trufflehog_adapter,
    "spiderfoot": spiderfoot_adapter,
    "exiftool": exiftool_adapter,
    "blockchair": blockchair_adapter,
    "etherscan": etherscan_adapter,
    "wayback": wayback_adapter,
    "github_profile": github_profile_adapter,
    "gravatar": gravatar_adapter,
    "blockstream": blockstream_adapter,
    "urlhaus": urlhaus_adapter,
    "certspotter": certspotter_adapter,
    "emailrep": emailrep_adapter,
    "otx": otx_adapter,
    "greynoise": greynoise_adapter,
    "ipinfo": ipinfo_adapter,
    "securitytrails": securitytrails_adapter,
    "assetfinder": assetfinder_adapter,
    "amass": amass_adapter,
    "gau": gau_adapter,
    "httpx": httpx_adapter,
    "phoneinfoga": phoneinfoga_adapter,
    "numverify": numverify_adapter,
    "twilio_lookup": twilio_lookup_adapter,
    "osm_companies": osm_companies_adapter,
    "company_website": company_website_adapter,
}

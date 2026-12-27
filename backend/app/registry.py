from __future__ import annotations

import os
import shutil
from dataclasses import dataclass

from .config import Settings


@dataclass(frozen=True)
class ModuleSpec:
    id: str
    name: str
    category: str
    description: str
    target_types: tuple[str, ...]
    api_keys: tuple[str, ...] = ()
    binary: str = ""
    active: bool = False
    default_enabled: bool = True
    reference_url: str = ""
    profile: str = ""
    engine: str = ""


MODULES: tuple[ModuleSpec, ...] = (
    ModuleSpec("maigret", "Maigret", "username", "Perfis públicos por username", ("username",), binary="maigret"),
    ModuleSpec("sherlock", "Sherlock", "username", "Username em plataformas públicas", ("username",), binary="sherlock", engine="sherlock-project/sherlock"),
    ModuleSpec(
        "sherlock_bellingcat",
        "Sherlock — perfil Bellingcat",
        "username",
        "Mesmo CLI oficial sherlock-project/sherlock (400+ sites), perfil Bellingcat Toolkit: print-found, no-color, CSV, NSFW desligado por padrão. Referência: https://bellingcat.gitbook.io/toolkit/more/all-tools/sherlock",
        ("username",),
        binary="sherlock",
        default_enabled=False,
        reference_url="https://bellingcat.gitbook.io/toolkit/more/all-tools/sherlock",
        profile="bellingcat",
        engine="sherlock-project/sherlock",
    ),
    ModuleSpec(
        "sherlock_hackers_arise",
        "Sherlock — perfil Hackers Arise",
        "username",
        "Mesmo CLI oficial sherlock-project/sherlock (400+ sites, sem API key/login), perfil Hackers Arise: CSV, print-found, no-color, timeout configurável, filtro --site e proxy apenas via ambiente. Referência: https://hackers-arise.com/open-source-intelligenceosint-sherlock-the-ultimate-username-enumeration-tool/",
        ("username",),
        binary="sherlock",
        default_enabled=False,
        reference_url="https://hackers-arise.com/open-source-intelligenceosint-sherlock-the-ultimate-username-enumeration-tool/",
        profile="hackers_arise",
        engine="sherlock-project/sherlock",
    ),
    ModuleSpec("whatsmyname", "WhatsMyName", "username", "Username via API", ("username",), api_keys=("whatsmyname",)),
    ModuleSpec("github_profile", "GitHub", "username", "Perfil, organizações e repositórios públicos no GitHub", ("username",)),
    ModuleSpec("holehe", "Holehe", "email", "Footprint público de e-mail", ("email",), binary="holehe"),
    ModuleSpec("hibp", "Have I Been Pwned", "email", "Metadados de breaches", ("email",), api_keys=("hibp",)),
    ModuleSpec("intelx", "Intelligence X", "email", "Somente metadados de registros indexados", ("email", "domain"), api_keys=("intelx",)),
    ModuleSpec("gravatar", "Gravatar", "email", "Perfil público do Gravatar pelo hash do e-mail", ("email",)),
    ModuleSpec("emailrep", "EmailRep", "email", "Reputação e metadados do e-mail", ("email",), api_keys=("emailrep",)),
    ModuleSpec("theharvester", "theHarvester", "domain", "Hosts e e-mails de fontes públicas", ("domain",), binary="theHarvester"),
    ModuleSpec("subfinder", "Subfinder", "domain", "Subdomínios passivos", ("domain",), binary="subfinder"),
    ModuleSpec("crtsh", "crt.sh", "domain", "Certificate Transparency", ("domain",)),
    ModuleSpec("certspotter", "Cert Spotter", "domain", "Subdomínios em certificados (Certificate Transparency)", ("domain",)),
    ModuleSpec("securitytrails", "SecurityTrails", "domain", "Subdomínios via SecurityTrails", ("domain",), api_keys=("securitytrails",)),
    ModuleSpec("assetfinder", "Assetfinder", "domain", "Subdomínios passivos", ("domain",), binary="assetfinder"),
    ModuleSpec("amass", "Amass", "domain", "Enumeração passiva de subdomínios (pesado)", ("domain",), binary="amass", default_enabled=False),
    ModuleSpec("wayback", "Wayback Machine", "domain", "Snapshots arquivados no Internet Archive", ("domain", "url")),
    ModuleSpec("gau", "gau", "domain", "URLs arquivadas conhecidas (getallurls)", ("domain", "url"), binary="gau", default_enabled=False),
    ModuleSpec("urlscan", "urlscan.io", "domain", "Scans públicos indexados", ("domain", "ip", "url"), api_keys=("urlscan",)),
    ModuleSpec("photon", "Photon", "domain", "Crawler ativo autorizado", ("domain", "url"), binary="photon", active=True, default_enabled=False),
    ModuleSpec("shodan", "Shodan", "ip", "Infraestrutura e serviços indexados", ("ip", "domain"), api_keys=("shodan",)),
    ModuleSpec("censys", "Censys", "ip", "Hosts e serviços indexados", ("ip", "domain"), api_keys=("censys_id", "censys_secret")),
    ModuleSpec("abuseipdb", "AbuseIPDB", "ip", "Reputação de IP", ("ip",), api_keys=("abuseipdb",)),
    ModuleSpec("virustotal", "VirusTotal", "ip", "Reputação e análise indexada", ("ip", "domain", "url"), api_keys=("virustotal",)),
    ModuleSpec("urlhaus", "URLhaus", "ip", "URLs maliciosas conhecidas (abuse.ch)", ("domain", "ip", "url")),
    ModuleSpec("otx", "AlienVault OTX", "ip", "Pulses e reputação de ameaça", ("domain", "ip", "url"), api_keys=("otx",)),
    ModuleSpec("greynoise", "GreyNoise", "ip", "Classificação de ruído/ameaça do IP", ("ip",), api_keys=("greynoise",)),
    ModuleSpec("ipinfo", "IPinfo", "ip", "ASN, organização e geolocalização do IP", ("ip",), api_keys=("ipinfo",)),
    ModuleSpec("nuclei", "Nuclei", "scan", "Scan ativo autorizado", ("domain", "ip", "url"), binary="nuclei", active=True, default_enabled=False),
    ModuleSpec("phoneinfoga", "PhoneInfoga", "phone", "OSINT de número internacional: país, operadora, tipo de linha e buscas públicas", ("phone",), binary="phoneinfoga"),
    ModuleSpec("numverify", "Numverify", "phone", "Validação, país, operadora e tipo de linha do número", ("phone",), api_keys=("numverify",)),
    ModuleSpec("twilio_lookup", "Twilio Lookup", "phone", "Line type intelligence e operadora do número", ("phone",), api_keys=("twilio_sid", "twilio_token")),
    ModuleSpec("httpx", "httpx", "scan", "Probing HTTP autorizado: status, título e tecnologias", ("domain", "ip", "url"), binary="httpx", active=True, default_enabled=False),
    ModuleSpec("trufflehog", "TruffleHog", "scan", "Segredos em repositório Git autorizado, sempre redigidos", ("url",), binary="trufflehog"),
    ModuleSpec("spiderfoot", "SpiderFoot", "scan", "Automação OSINT passiva self-hosted", ("username", "email", "domain", "ip", "url"), binary="spiderfoot", default_enabled=False),
    ModuleSpec("exiftool", "ExifTool", "metadata", "Metadados de arquivo enviado", ("file",), binary="exiftool", default_enabled=False),
    ModuleSpec("blockchair", "Blockchair", "blockchain", "Endereço público BTC/ETH", ("wallet",), api_keys=("blockchair",)),
    ModuleSpec("etherscan", "Etherscan", "blockchain", "Endereço público Ethereum", ("wallet",), api_keys=("etherscan",)),
    ModuleSpec("blockstream", "Blockstream", "blockchain", "Saldo e transações de endereço Bitcoin", ("wallet",)),
    ModuleSpec("osm_companies", "Empresas no mapa (OSM)", "empresa", "Empresas do segmento na cidade via OpenStreetMap, com pin no mapa, contato público e score de oportunidade. Alvo: empresas: padaria em Campinas", ("company_query",)),
    ModuleSpec("company_website", "Site da empresa", "empresa", "Avalia a home do site das empresas encontradas (HTTPS, celular, velocidade, contato, tecnologia) e gera rascunho de proposta com links de WhatsApp/e-mail. Nada é enviado automaticamente", ("company_query",)),
)

MODULE_BY_ID = {module.id: module for module in MODULES}


def binary_path(module_id: str, settings: Settings) -> str:
    spec = MODULE_BY_ID[module_id]
    override = settings.binary_override(module_id)
    if not override and module_id in {"sherlock_bellingcat", "sherlock_hackers_arise"}:
        override = settings.binary_override("sherlock")
    if override:
        found = shutil.which(override)
        if found:
            return found
        if os.path.isfile(override) and os.access(override, os.X_OK):
            return override
        return ""
    if module_id == "spiderfoot" and settings.spiderfoot_path:
        path = settings.spiderfoot_path
        return path if os.path.isfile(path) else ""
    candidates = [spec.binary]
    if module_id == "theharvester":
        candidates.append("theharvester")
    if module_id == "spiderfoot":
        candidates.extend(["sf.py", "/opt/spiderfoot/sf.py"])
    for candidate in candidates:
        found = shutil.which(candidate)
        if found:
            return found
        if candidate.startswith("/") and os.path.isfile(candidate):
            return candidate
    return ""


def module_availability(spec: ModuleSpec, settings: Settings) -> dict[str, object]:
    missing_key = any(not settings.api_key(name) for name in spec.api_keys)
    missing_binary = bool(spec.binary and not binary_path(spec.id, settings))
    if missing_key:
        status, reason = "skipped", "no API key"
    elif missing_binary:
        status, reason = "skipped", f"binary not found: {spec.binary}"
    elif spec.active and not settings.allow_active_scan:
        status, reason = "disabled", "active scan disabled by server"
    else:
        status, reason = "available", ""
    return {
        "id": spec.id,
        "name": spec.name,
        "category": spec.category,
        "description": spec.description,
        "target_types": list(spec.target_types),
        "requires_api_key": bool(spec.api_keys),
        "api_key_configured": not missing_key,
        "binary": spec.binary or None,
        "binary_available": not missing_binary if spec.binary else None,
        "active": spec.active,
        "default_enabled": spec.default_enabled,
        "reference_url": spec.reference_url or None,
        "profile": spec.profile or None,
        "engine": spec.engine or None,
        "same_engine_as": "sherlock"
        if spec.id in {"sherlock_bellingcat", "sherlock_hackers_arise"}
        else None,
        "status": status,
        "reason": reason,
    }


def compatible_modules(target_type: str) -> list[str]:
    return [
        spec.id
        for spec in MODULES
        if target_type in spec.target_types and spec.default_enabled
    ]

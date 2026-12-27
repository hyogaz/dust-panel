from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{2,64}$")
ETH_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")
BTC_RE = re.compile(r"^(bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$")
# E.164: "+" obrigatório, 8-15 dígitos; espaços/parênteses/hífens/pontos são
# aceitos na entrada e removidos na normalização. Número puro sem "+" não é
# phone (continua username), para não quebrar usernames numéricos.
PHONE_RE = re.compile(r"^\+[0-9\s().-]{7,}$")
# Prospecção de empresas: "empresas: padaria em Campinas" (aceita "empresa:").
COMPANY_QUERY_RE = re.compile(
    r"^empresas?\s*:\s*(.+?)\s+em\s+(.+)$", re.IGNORECASE
)


def parse_company_query(raw: str) -> tuple[str, str] | None:
    match = COMPANY_QUERY_RE.match(raw.strip())
    if not match:
        return None
    segment = re.sub(r"\s+", " ", match.group(1)).strip(" ,")
    city = re.sub(r"\s+", " ", match.group(2)).strip(" ,")
    if len(segment) < 2 or len(city) < 2:
        return None
    return segment, city


def classify_target(raw: str) -> tuple[str, str]:
    target = raw.strip()
    if not target or len(target) > 2048:
        raise ValueError("target is required and must be at most 2048 characters")

    company_query = parse_company_query(target)
    if company_query:
        segment, city = company_query
        return "company_query", f"empresas: {segment} em {city}"

    if EMAIL_RE.fullmatch(target):
        local, domain = target.rsplit("@", 1)
        return "email", f"{local}@{domain.lower()}"

    try:
        return "ip", str(ipaddress.ip_address(target))
    except ValueError:
        pass

    if ETH_RE.fullmatch(target) or BTC_RE.fullmatch(target):
        return "wallet", target

    parsed = urlparse(target)
    if parsed.scheme in {"http", "https"} and parsed.netloc:
        host = (parsed.hostname or "").lower()
        if not host:
            raise ValueError("invalid URL target")
        # Do not retain credentials embedded in a URL.
        netloc = host
        if parsed.port:
            netloc = f"{host}:{parsed.port}"
        normalized = parsed._replace(netloc=netloc, fragment="").geturl()
        return "url", normalized

    domain = target.rstrip(".").lower()
    if DOMAIN_RE.fullmatch(domain):
        try:
            return "domain", domain.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError("invalid domain target") from exc

    if PHONE_RE.fullmatch(target):
        digits = re.sub(r"\D", "", target)
        if 8 <= len(digits) <= 15 and not digits.startswith("0"):
            return "phone", f"+{digits}"

    username = target.removeprefix("@")
    if USERNAME_RE.fullmatch(username):
        return "username", username

    raise ValueError("unsupported target format")


def target_host(target: str, target_type: str) -> str:
    if target_type == "domain":
        return target
    if target_type == "url":
        return (urlparse(target).hostname or "").lower()
    if target_type == "email":
        return target.rsplit("@", 1)[-1].lower()
    return ""


def target_url(target: str, target_type: str) -> str:
    if target_type == "url":
        return target
    if target_type in {"domain", "ip"}:
        return f"https://{target}"
    return ""

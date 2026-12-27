"""Prospecção de empresas com dados públicos (OpenStreetMap).

Lógica pura (sem rede): mapeamento segmento -> tags OSM, montagem da query
Overpass, parsing de elementos, avaliação de home de site, score de
oportunidade e rascunho de proposta. A parte de rede fica em adapters.py.

Nada aqui envia mensagem: proposta é só rascunho + links (wa.me/mailto)
para o usuário revisar e clicar.
"""

from __future__ import annotations

import html
import ipaddress
import re
import unicodedata
from typing import Any
from urllib.parse import quote, urlparse

# Seletor OSM = lista de (chave, valor); valor começando com "~" vira regex.
Selector = list[tuple[str, str]]

SEGMENT_TAGS: dict[str, list[Selector]] = {
    "padaria": [[("shop", "bakery")]],
    "restaurante": [[("amenity", "restaurant")]],
    "barbearia": [[("shop", "hairdresser")]],
    "academia": [
        [("leisure", "fitness_centre")],
        [("leisure", "sports_centre")],
        [("amenity", "gym")],
    ],
    "dentista": [[("amenity", "dentist")], [("healthcare", "dentist")]],
    "oficina": [[("shop", "car_repair")]],
    "farmacia": [[("amenity", "pharmacy")]],
    "petshop": [[("shop", "pet")]],
    "pet shop": [[("shop", "pet")]],
    "salao": [[("shop", "beauty")], [("shop", "hairdresser")]],
    "salao de beleza": [[("shop", "beauty")], [("shop", "hairdresser")]],
    "pizzaria": [[("amenity", "restaurant"), ("cuisine", "~pizza")]],
    "mercado": [[("shop", "supermarket")], [("shop", "convenience")]],
    "supermercado": [[("shop", "supermarket")]],
    "hotel": [[("tourism", "hotel")]],
    "advocacia": [[("office", "lawyer")]],
    "advogado": [[("office", "lawyer")]],
    "contabilidade": [[("office", "accountant")]],
    "contador": [[("office", "accountant")]],
    "imobiliaria": [[("office", "estate_agent")]],
    "escola": [[("amenity", "school")]],
    "clinica": [
        [("amenity", "clinic")],
        [("healthcare", "clinic")],
        [("amenity", "doctors")],
    ],
    "lavanderia": [[("shop", "laundry")]],
    "floricultura": [[("shop", "florist")]],
    "papelaria": [[("shop", "stationery")]],
    "autopecas": [[("shop", "car_parts")]],
    "bar": [[("amenity", "bar")], [("amenity", "pub")]],
    "cafe": [[("amenity", "cafe")]],
    "lanchonete": [[("amenity", "fast_food")], [("amenity", "cafe")]],
    "loja de roupas": [[("shop", "clothes")]],
    "otica": [[("shop", "optician")]],
    "veterinaria": [[("amenity", "veterinary")]],
    "posto de gasolina": [[("amenity", "fuel")]],
}


def normalize_segment(segment: str) -> str:
    text = unicodedata.normalize("NFKD", segment.strip().lower())
    text = "".join(ch for ch in text if not unicodedata.combining(ch))
    return re.sub(r"\s+", " ", text)


def segment_selectors(segment: str) -> list[Selector]:
    """Tags OSM do segmento; fallback: busca pelo nome (regex, sem caixa)."""
    key = normalize_segment(segment)
    candidates = [key]
    if key.endswith("s") and len(key) > 3:
        candidates.append(key[:-1])
    if key.endswith("es") and len(key) > 4:
        candidates.append(key[:-2])
    for candidate in candidates:
        if candidate in SEGMENT_TAGS:
            return SEGMENT_TAGS[candidate]
    safe = re.escape(key)
    return [[("name", f"~{safe}")]]


def _overpass_filter(selector: Selector) -> str:
    parts = []
    for key, value in selector:
        if value.startswith("~"):
            parts.append(f'["{key}"~"{value[1:]}",i]')
        else:
            parts.append(f'["{key}"="{value}"]')
    return "".join(parts)


def build_overpass_query(
    segment: str, lat: float, lng: float, radius_m: int, limit: int
) -> str:
    selectors = segment_selectors(segment)
    lines = []
    for selector in selectors:
        tag_filter = _overpass_filter(selector)
        for element_type in ("node", "way", "relation"):
            lines.append(
                f"  {element_type}{tag_filter}(around:{radius_m},{lat},{lng});"
            )
    body = "\n".join(lines)
    return f"[out:json][timeout:30];\n(\n{body}\n);\nout center tags {limit};"


def _first_tag(tags: dict[str, Any], *keys: str) -> str:
    for key in keys:
        value = str(tags.get(key) or "").strip()
        if value:
            return value
    return ""


def normalize_website(raw: str) -> str:
    site = raw.strip()
    if not site:
        return ""
    if not re.match(r"^https?://", site, flags=re.IGNORECASE):
        site = f"https://{site.lstrip('/')}"
    parsed = urlparse(site)
    if not parsed.hostname:
        return ""
    return site


def company_from_element(element: dict[str, Any]) -> dict[str, Any] | None:
    tags = element.get("tags") or {}
    if not isinstance(tags, dict):
        return None
    name = str(tags.get("name") or "").strip()
    if not name:
        return None
    center = element.get("center") or {}
    lat = element.get("lat", center.get("lat"))
    lng = element.get("lon", center.get("lon"))
    if not isinstance(lat, (int, float)) or not isinstance(lng, (int, float)):
        return None
    street = _first_tag(tags, "addr:street")
    number = _first_tag(tags, "addr:housenumber")
    address_parts = [
        f"{street}, {number}" if street and number else street,
        _first_tag(tags, "addr:suburb", "addr:neighbourhood"),
        _first_tag(tags, "addr:city"),
        _first_tag(tags, "addr:postcode"),
    ]
    address = _first_tag(tags, "addr:full") or " - ".join(
        part for part in address_parts if part
    )
    category = _first_tag(
        tags, "shop", "amenity", "office", "leisure", "tourism", "healthcare", "craft"
    )
    osm_type = str(element.get("type") or "node")
    osm_id = element.get("id")
    return {
        "name": name,
        "osm_type": osm_type,
        "osm_id": osm_id,
        "osm_url": f"https://www.openstreetmap.org/{osm_type}/{osm_id}",
        "lat": float(lat),
        "lng": float(lng),
        "address": address,
        "phone": _first_tag(
            tags, "contact:phone", "phone", "contact:mobile", "mobile"
        ),
        "whatsapp": _first_tag(tags, "contact:whatsapp", "whatsapp"),
        "email": _first_tag(tags, "contact:email", "email").lower(),
        "website": normalize_website(
            _first_tag(tags, "contact:website", "website", "url")
        ),
        "opening_hours": _first_tag(tags, "opening_hours"),
        "category": category,
        "brand": _first_tag(tags, "brand", "operator"),
    }


def phone_digits(raw: str) -> str:
    digits = re.sub(r"\D", "", raw or "")
    digits = digits.removeprefix("00")
    if len(digits) in {10, 11} and not digits.startswith("55"):
        digits = f"55{digits}"
    return digits


def whatsapp_url(phone: str, message: str) -> str:
    digits = phone_digits(phone)
    if not (12 <= len(digits) <= 13):
        return ""
    return f"https://wa.me/{digits}?text={quote(message)}"


def mailto_url(email: str, subject: str, body: str) -> str:
    if not email or "@" not in email:
        return ""
    return f"mailto:{email}?subject={quote(subject)}&body={quote(body)}"


# ---------------------------------------------------------------------------
# Avaliação da home do site
# ---------------------------------------------------------------------------

_TECH_MARKERS: list[tuple[str, tuple[str, ...]]] = [
    ("WordPress", ("wp-content", "wp-includes", "wordpress")),
    ("Wix", ("wix.com", "wixstatic", "_wix")),
    ("Shopify", ("cdn.shopify.com", "shopify")),
    ("Squarespace", ("squarespace",)),
    ("Webflow", ("webflow",)),
    ("Joomla", ("joomla",)),
    ("Drupal", ("drupal",)),
    ("Blogger", ("blogger.com", "blogspot")),
    ("VTEX", ("vtex",)),
    ("Nuvemshop", ("nuvemshop", "tiendanube")),
    ("Loja Integrada", ("lojaintegrada",)),
]

_EMAIL_RE = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_BR_PHONE_RE = re.compile(
    r"(?:\+?55[\s.-]?)?(?:\(?\d{2}\)?[\s.-]?)?9?\d{4}[\s.-]\d{4}"
)


def _meta_content(page: str, name: str) -> str:
    patterns = [
        rf'<meta[^>]+name=["\']{name}["\'][^>]+content=["\']([^"\']*)["\']',
        rf'<meta[^>]+content=["\']([^"\']*)["\'][^>]+name=["\']{name}["\']',
    ]
    for pattern in patterns:
        match = re.search(pattern, page, flags=re.IGNORECASE)
        if match:
            return html.unescape(match.group(1)).strip()
    return ""


def analyze_homepage(page: str, final_url: str) -> dict[str, Any]:
    title_match = re.search(
        r"<title[^>]*>(.*?)</title>", page, flags=re.IGNORECASE | re.DOTALL
    )
    title = (
        html.unescape(re.sub(r"\s+", " ", title_match.group(1))).strip()
        if title_match
        else ""
    )
    lowered = page.lower()
    technology = ""
    for label, markers in _TECH_MARKERS:
        if any(marker in lowered for marker in markers):
            technology = label
            break
    whatsapp_links = re.findall(
        r"https?://(?:wa\.me|api\.whatsapp\.com)/[^\s\"'<>]+", page, flags=re.IGNORECASE
    )
    instagram = re.findall(
        r"https?://(?:www\.)?instagram\.com/[A-Za-z0-9_.]+", page, flags=re.IGNORECASE
    )
    facebook = re.findall(
        r"https?://(?:www\.)?facebook\.com/[A-Za-z0-9_.]+", page, flags=re.IGNORECASE
    )
    emails = sorted({email.lower() for email in _EMAIL_RE.findall(page)})[:5]
    phones = sorted({phone.strip() for phone in _BR_PHONE_RE.findall(page)})[:5]
    return {
        "website_title": title[:200],
        "website_meta_description": _meta_content(page, "description")[:300],
        "website_mobile_viewport": bool(_meta_content(page, "viewport")),
        "website_technology": technology,
        "website_emails": emails,
        "website_phones": phones,
        "website_whatsapp": whatsapp_links[0] if whatsapp_links else "",
        "website_instagram": instagram[0] if instagram else "",
        "website_facebook": facebook[0] if facebook else "",
        "website_final_url": final_url,
    }


def is_public_host(hostname: str) -> bool:
    host = (hostname or "").strip().lower().rstrip(".")
    if not host or host in {"localhost"} or host.endswith(
        (".local", ".internal", ".home", ".lan", ".corp")
    ):
        return False
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        return "." in host


# ---------------------------------------------------------------------------
# Score de oportunidade + proposta
# ---------------------------------------------------------------------------

def opportunity(
    company: dict[str, Any], site: dict[str, Any] | None
) -> tuple[int, list[str], str]:
    """Retorna (score 0-100 maior=melhor pra propor, motivos, qualidade)."""
    website = company.get("website") or ""
    has_contact = bool(company.get("phone") or company.get("email"))
    if not website:
        score = 90 + (5 if company.get("phone") else 0) + (5 if company.get("email") else 0)
        reasons = ["sem site cadastrado"]
        if company.get("phone"):
            reasons.append("tem telefone público pra contato")
        return min(score, 100), reasons, "sem_site"

    if site is None:
        # Site existe mas não foi avaliado (limite da leva ou host não público).
        return 45, ["site cadastrado, ainda não avaliado"], "nao_avaliado"

    reasons: list[str] = []
    score = 10
    status = site.get("website_status")
    if site.get("website_error") or (isinstance(status, int) and status >= 400):
        reasons.append("site fora do ar ou com erro")
        score += 65
    if not site.get("website_https"):
        reasons.append("site sem HTTPS")
        score += 20
    if not site.get("website_mobile_viewport"):
        reasons.append("site não é adaptado pra celular")
        score += 20
    response_ms = site.get("website_response_ms")
    if isinstance(response_ms, int) and response_ms > 3000:
        reasons.append("site lento pra carregar")
        score += 15
    elif isinstance(response_ms, int) and response_ms > 1500:
        reasons.append("site um pouco lento")
        score += 8
    if not site.get("website_title"):
        reasons.append("site sem título")
        score += 10
    if not site.get("website_meta_description"):
        reasons.append("site sem descrição pro Google")
        score += 8
    site_contact = bool(
        site.get("website_emails")
        or site.get("website_phones")
        or site.get("website_whatsapp")
    )
    if not site_contact and not has_contact:
        reasons.append("sem contato fácil no site")
        score += 15
    if not site.get("website_instagram") and not site.get("website_facebook"):
        reasons.append("sem redes sociais linkadas")
        score += 5

    score = min(score, 85)
    quality = "bom" if score <= 20 else "regular" if score <= 45 else "fraco"
    if quality == "bom":
        reasons = ["site já está bom e completo"]
    return score, reasons, quality


def proposal_draft(company: dict[str, Any], reasons: list[str]) -> str:
    name = company.get("name") or "vocês"
    hooks = {
        "sem site cadastrado": "vi que vocês ainda não têm um site",
        "site fora do ar ou com erro": "vi que o site de vocês está fora do ar",
        "site sem HTTPS": "vi que o site de vocês ainda não tem HTTPS (cadeado de segurança)",
        "site não é adaptado pra celular": "vi que o site de vocês não abre bem no celular",
        "site lento pra carregar": "vi que o site de vocês demora pra carregar",
        "site um pouco lento": "vi que o site de vocês poderia carregar mais rápido",
        "site sem descrição pro Google": "vi que o site de vocês não aparece bem no Google",
        "sem contato fácil no site": "vi que é difícil achar o contato de vocês no site",
        "sem redes sociais linkadas": "vi que as redes sociais de vocês não estão linkadas no site",
    }
    picked = [hooks[reason] for reason in reasons if reason in hooks][:2]
    if not picked:
        picked = ["conheci o trabalho de vocês e tive uma ideia pra presença online"]
    detail = " e ".join(picked)
    return (
        f"Olá, equipe da {name}! Tudo bem? {detail.capitalize()}. "
        "Trabalho com criação e melhoria de sites e posso montar uma proposta "
        "sem compromisso, pensada pro tamanho do negócio de vocês. "
        "Posso te mandar os detalhes por aqui?"
    )


def company_metadata(
    company: dict[str, Any],
    *,
    segment: str,
    city: str,
    site: dict[str, Any] | None = None,
    evaluated: bool = False,
) -> dict[str, Any]:
    score, reasons, quality = opportunity(company, site if evaluated else None)
    if not company.get("website"):
        # Sem site o score não depende de avaliação.
        score, reasons, quality = opportunity(company, None)
    draft = proposal_draft(company, reasons)
    phone = company.get("whatsapp") or company.get("phone") or ""
    metadata: dict[str, Any] = {
        "name": company.get("name", ""),
        "segment": segment,
        "city": city,
        "category": company.get("category", ""),
        "address": company.get("address", ""),
        "phone": company.get("phone", ""),
        "email": company.get("email", ""),
        "website": company.get("website", ""),
        "opening_hours": company.get("opening_hours", ""),
        "osm_url": company.get("osm_url", ""),
        "source": "OpenStreetMap",
        "opportunity_score": score,
        "opportunity_reasons": reasons,
        "website_quality": quality,
        "proposal_draft": draft,
        "whatsapp_url": whatsapp_url(phone, draft),
        "mailto_url": mailto_url(
            company.get("email", ""),
            f"Proposta para {company.get('name', 'sua empresa')}",
            draft,
        ),
    }
    if evaluated and site:
        metadata.update(site)
        if not metadata["whatsapp_url"] and site.get("website_whatsapp"):
            metadata["whatsapp_url"] = site["website_whatsapp"]
        if not metadata["mailto_url"] and site.get("website_emails"):
            metadata["mailto_url"] = mailto_url(
                site["website_emails"][0],
                f"Proposta para {company.get('name', 'sua empresa')}",
                draft,
            )
    return metadata

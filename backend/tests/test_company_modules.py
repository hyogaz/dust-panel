from __future__ import annotations

import asyncio
from urllib.parse import unquote

import pytest

from app import adapters
from app.companies import (
    analyze_homepage,
    build_overpass_query,
    company_from_element,
    company_metadata,
    is_public_host,
    mailto_url,
    opportunity,
    proposal_draft,
    segment_selectors,
    whatsapp_url,
)
from app.config import Settings
from app.registry import MODULE_BY_ID
from app.targets import classify_target, parse_company_query

COMPANY_MODULES = {"osm_companies", "company_website"}


def make_settings(**overrides: object) -> Settings:
    values: dict[str, object] = {"api_keys": {}, "binaries": {}}
    values.update(overrides)
    return Settings(**values)  # type: ignore[arg-type]


def test_company_modules_registered() -> None:
    assert COMPANY_MODULES <= set(MODULE_BY_ID)
    assert set(adapters.ADAPTERS) == set(MODULE_BY_ID)
    assert len(MODULE_BY_ID) == 43
    for module_id in COMPANY_MODULES:
        spec = MODULE_BY_ID[module_id]
        assert spec.category == "empresa"
        assert spec.target_types == ("company_query",)
        assert spec.api_keys == ()


def test_company_query_detection() -> None:
    assert classify_target("empresas: padaria em Campinas") == (
        "company_query",
        "empresas: padaria em Campinas",
    )
    assert classify_target("empresa:  Barbearia   em  São Paulo") == (
        "company_query",
        "empresas: Barbearia em São Paulo",
    )
    assert parse_company_query("empresas: loja de roupas em Belo Horizonte") == (
        "loja de roupas",
        "Belo Horizonte",
    )
    # Demais tipos intactos.
    assert classify_target("example.com") == ("domain", "example.com")
    assert classify_target("+55 11 99999-9999") == ("phone", "+5511999999999")
    assert classify_target("@some_user") == ("username", "some_user")
    assert parse_company_query("padaria em Campinas") is None
    with pytest.raises(ValueError):
        classify_target("empresas: x em y")


def test_segment_to_osm_tags() -> None:
    assert segment_selectors("padaria") == [[("shop", "bakery")]]
    assert segment_selectors("Farmácia") == [[("amenity", "pharmacy")]]
    assert segment_selectors("barbearias") == [[("shop", "hairdresser")]]
    assert segment_selectors("autopeças") == [[("shop", "car_parts")]]
    assert [("leisure", "fitness_centre")] in segment_selectors("academia")
    # Segmento desconhecido cai pra busca por nome.
    assert segment_selectors("borracharia") == [[("name", "~borracharia")]]
    query = build_overpass_query("padaria", -22.9, -47.06, 5000, 50)
    assert 'node["shop"="bakery"](around:5000,-22.9,-47.06)' in query
    assert "out center tags 50" in query


def _element(**tags: object) -> dict:
    base = {
        "name": "Padaria Pão Dourado",
        "shop": "bakery",
        "addr:street": "Rua das Flores",
        "addr:housenumber": "123",
        "addr:city": "Campinas",
        "phone": "+55 19 99999-1234",
        "contact:email": "Contato@PaoDourado.com.br",
        "opening_hours": "Mo-Sa 06:00-20:00",
    }
    base.update(tags)
    return {"type": "node", "id": 42, "lat": -22.905, "lon": -47.06, "tags": base}


def test_company_from_element() -> None:
    company = company_from_element(_element(website="paodourado.com.br"))
    assert company is not None
    assert company["name"] == "Padaria Pão Dourado"
    assert company["website"] == "https://paodourado.com.br"
    assert company["email"] == "contato@paodourado.com.br"
    assert company["address"] == "Rua das Flores, 123 - Campinas"
    assert company["lat"] == -22.905
    # Way/relation usam center; sem nome é descartado.
    way = {"type": "way", "id": 7, "center": {"lat": -22.9, "lon": -47.1},
           "tags": {"name": "Academia X", "leisure": "fitness_centre"}}
    assert company_from_element(way)["lat"] == -22.9  # type: ignore[index]
    assert company_from_element({"type": "node", "id": 1, "lat": 0, "lon": 0,
                                 "tags": {"shop": "bakery"}}) is None


def test_opportunity_score_ordering() -> None:
    no_site = {"name": "A", "website": "", "phone": "+55 19 99999-1234", "email": ""}
    bad_site = {"name": "B", "website": "http://b.example.com", "phone": "", "email": ""}
    bad_eval = {
        "website_status": 200,
        "website_https": False,
        "website_mobile_viewport": False,
        "website_response_ms": 4500,
        "website_title": "",
        "website_meta_description": "",
        "website_emails": [],
        "website_phones": [],
        "website_whatsapp": "",
        "website_instagram": "",
        "website_facebook": "",
    }
    good_site = {"name": "C", "website": "https://c.example.com", "phone": "", "email": ""}
    good_eval = {
        "website_status": 200,
        "website_https": True,
        "website_mobile_viewport": True,
        "website_response_ms": 400,
        "website_title": "C",
        "website_meta_description": "desc",
        "website_emails": ["oi@c.example.com"],
        "website_phones": [],
        "website_whatsapp": "https://wa.me/5519999991234",
        "website_instagram": "https://instagram.com/c",
        "website_facebook": "",
    }
    score_no, reasons_no, quality_no = opportunity(no_site, None)
    score_bad, reasons_bad, quality_bad = opportunity(bad_site, bad_eval)
    score_good, _, quality_good = opportunity(good_site, good_eval)
    assert score_no > score_bad > score_good
    assert quality_no == "sem_site"
    assert quality_bad == "fraco"
    assert quality_good == "bom"
    assert "sem site cadastrado" in reasons_no
    assert "site sem HTTPS" in reasons_bad
    assert "site não é adaptado pra celular" in reasons_bad


def test_proposal_and_contact_links() -> None:
    company = {
        "name": "Padaria Pão Dourado",
        "website": "",
        "phone": "(19) 99999-1234",
        "email": "contato@paodourado.com.br",
        "whatsapp": "",
        "address": "",
        "category": "bakery",
        "opening_hours": "",
        "osm_url": "https://www.openstreetmap.org/node/42",
    }
    metadata = company_metadata(company, segment="padaria", city="Campinas")
    assert metadata["opportunity_score"] == 100
    assert "Padaria Pão Dourado" in metadata["proposal_draft"]
    assert "ainda não têm um site" in metadata["proposal_draft"]
    assert metadata["whatsapp_url"].startswith("https://wa.me/5519999991234?text=")
    assert "Padaria" in unquote(metadata["whatsapp_url"])
    assert metadata["mailto_url"].startswith(
        "mailto:contato@paodourado.com.br?subject="
    )
    assert whatsapp_url("123", "oi") == ""
    assert mailto_url("", "a", "b") == ""
    draft = proposal_draft(company, ["site não é adaptado pra celular"])
    assert "não abre bem no celular" in draft


def test_homepage_analysis_and_public_host() -> None:
    page = """
    <html><head><title>Padaria Boa</title>
    <meta name="description" content="Pães artesanais">
    <meta name="viewport" content="width=device-width">
    <link rel="stylesheet" href="/wp-content/themes/x/style.css"></head>
    <body>contato@padariaboa.com.br (19) 99999-1234
    <a href="https://wa.me/5519999991234">Whats</a>
    <a href="https://instagram.com/padariaboa">Insta</a></body></html>
    """
    site = analyze_homepage(page, "https://padariaboa.com.br/")
    assert site["website_title"] == "Padaria Boa"
    assert site["website_meta_description"] == "Pães artesanais"
    assert site["website_mobile_viewport"] is True
    assert site["website_technology"] == "WordPress"
    assert site["website_emails"] == ["contato@padariaboa.com.br"]
    assert site["website_whatsapp"].startswith("https://wa.me/")
    assert site["website_instagram"] == "https://instagram.com/padariaboa"
    assert is_public_host("padariaboa.com.br") is True
    assert is_public_host("localhost") is False
    assert is_public_host("192.168.0.10") is False
    assert is_public_host("servidor.local") is False


def _mock_osm(monkeypatch, elements: list[dict]) -> dict:
    captured: dict = {"calls": []}
    adapters._company_cache.clear()

    async def fake_http_json(module, settings, method, url, **kwargs):
        captured["calls"].append((module, method, url, kwargs))
        if module == "nominatim":
            return 200, [{"lat": "-22.9056", "lon": "-47.0608"}]
        if module == "overpass":
            return 200, {"elements": elements}
        raise AssertionError(module)

    monkeypatch.setattr(adapters, "_http_json", fake_http_json)
    return captured


def test_osm_companies_adapter(monkeypatch) -> None:
    elements = [
        _element(),
        {
            "type": "node", "id": 43, "lat": -22.91, "lon": -47.07,
            "tags": {
                "name": "Padaria Com Site", "shop": "bakery",
                "website": "https://comsite.example.com",
            },
        },
    ]
    captured = _mock_osm(monkeypatch, elements)
    result = asyncio.run(
        adapters.osm_companies_adapter(
            "empresas: padaria em Campinas", "company_query", make_settings()
        )
    )
    assert result.status == "completed"
    assert len(result.entities) == 2
    # Ordenado por oportunidade: sem site primeiro.
    first = result.entities[0]
    assert first.type == "company"
    assert first.label == "Padaria Pão Dourado"
    assert first.lat == -22.905 and first.lng == -47.06
    assert first.metadata["opportunity_score"] == 100
    assert first.metadata["whatsapp_url"].startswith("https://wa.me/5519999991234")
    assert result.entities[1].metadata["website"] == "https://comsite.example.com"
    modules_called = [call[0] for call in captured["calls"]]
    assert modules_called == ["nominatim", "overpass"]
    overpass_body = captured["calls"][1][3]["form_body"]["data"]
    assert '["shop"="bakery"]' in overpass_body


def test_company_website_adapter(monkeypatch) -> None:
    elements = [
        _element(),
        {
            "type": "node", "id": 43, "lat": -22.91, "lon": -47.07,
            "tags": {
                "name": "Padaria Com Site", "shop": "bakery",
                "website": "http://comsite.example.com",
                "phone": "+55 19 98888-0000",
            },
        },
    ]
    _mock_osm(monkeypatch, elements)

    async def fake_fetch(website, settings):
        assert website == "http://comsite.example.com"
        return {
            "website_status": 200,
            "website_https": False,
            "website_mobile_viewport": False,
            "website_response_ms": 900,
            "website_title": "Com Site",
            "website_meta_description": "",
            "website_emails": [],
            "website_phones": [],
            "website_whatsapp": "",
            "website_instagram": "",
            "website_facebook": "",
            "website_technology": "Wix",
        }

    monkeypatch.setattr(adapters, "_fetch_company_homepage", fake_fetch)
    result = asyncio.run(
        adapters.company_website_adapter(
            "empresas: padaria em Campinas", "company_query", make_settings()
        )
    )
    assert result.status == "completed"
    assert len(result.entities) == 2
    by_label = {entity.label: entity for entity in result.entities}
    evaluated = by_label["Padaria Com Site"]
    assert evaluated.metadata["website_quality"] == "fraco"
    assert "site sem HTTPS" in evaluated.metadata["opportunity_reasons"]
    assert evaluated.metadata["website_technology"] == "Wix"
    assert "não abre bem no celular" in evaluated.metadata["proposal_draft"]
    assert evaluated.metadata["whatsapp_url"].startswith("https://wa.me/5519988880000")
    # Sem site continua no topo da oportunidade.
    assert result.entities[0].label == "Padaria Pão Dourado"

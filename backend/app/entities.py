from __future__ import annotations

import math
import re
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urlparse

SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|secret|token|credential|private[_-]?key|authorization|cookie|raw|api[_-]?key)",
    re.IGNORECASE,
)
EMAIL_RE = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+")


@dataclass
class Entity:
    type: str
    value: str
    label: str = ""
    url: str = ""
    confidence: float = 0.7
    severity: str = "info"
    relation: str = "found_by"
    metadata: dict[str, Any] = field(default_factory=dict)
    lat: float | None = None
    lng: float | None = None
    asn: str = ""
    country: str = ""
    city: str = ""

    @property
    def normalized(self) -> str:
        value = self.value.strip()
        if self.type in {"domain", "subdomain", "email", "username", "profile"}:
            value = value.lower()
        if self.type == "url":
            parsed = urlparse(value)
            value = parsed._replace(fragment="").geturl().rstrip("/").lower()
        return value

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["value"] = self.value.strip()
        data["label"] = self.label or self.value.strip()
        data["metadata"] = redact(self.metadata)
        data["confidence"] = max(0.0, min(1.0, float(self.confidence)))
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Entity:
        return cls(
            type=str(data.get("type", "result")),
            value=str(data.get("value", "")),
            label=str(data.get("label", "")),
            url=str(data.get("url", "")),
            confidence=float(data.get("confidence", 0.7) or 0.7),
            severity=str(data.get("severity", "info")),
            relation=str(data.get("relation", "found_by")),
            metadata=dict(data.get("metadata") or {}),
            lat=data.get("lat"),
            lng=data.get("lng"),
            asn=str(data.get("asn", "")),
            country=str(data.get("country", "")),
            city=str(data.get("city", "")),
        )


@dataclass
class ModuleResult:
    status: str  # completed | skipped | failed
    entities: list[Entity] = field(default_factory=list)
    reason: str = ""
    error: str = ""


def redact(value: Any, depth: int = 0) -> Any:
    if depth > 6:
        return "[redacted]"
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            if SENSITIVE_KEY_RE.search(key_str):
                continue
            result[key_str] = redact(item, depth + 1)
        return result
    if isinstance(value, list):
        return [redact(item, depth + 1) for item in value[:100]]
    if isinstance(value, str):
        return value[:2000]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)[:2000]


def dedupe_entities(entities: list[Entity], limit: int) -> list[Entity]:
    seen: dict[tuple[str, str], Entity] = {}
    for entity in entities:
        if not entity.value.strip():
            continue
        key = (entity.type, entity.normalized)
        existing = seen.get(key)
        if existing is None:
            seen[key] = entity
        else:
            existing.confidence = max(existing.confidence, entity.confidence)
            existing.metadata = {**entity.metadata, **existing.metadata}
            if not existing.url and entity.url:
                existing.url = entity.url
            if existing.lat is None and entity.lat is not None:
                existing.lat, existing.lng = entity.lat, entity.lng
                existing.asn, existing.country, existing.city = (
                    entity.asn,
                    entity.country,
                    entity.city,
                )
        if len(seen) >= limit:
            break
    return list(seen.values())


def extract_entities_from_text(text: str, source_label: str = "") -> list[Entity]:
    entities: list[Entity] = []
    for url in URL_RE.findall(text):
        clean = url.rstrip(".,;")
        entities.append(
            Entity(
                type="url",
                value=clean,
                label=clean,
                url=clean,
                confidence=0.65,
                metadata={"source": source_label} if source_label else {},
            )
        )
    for email in EMAIL_RE.findall(text):
        entities.append(Entity(type="email", value=email.lower(), confidence=0.7))
    for ip in IP_RE.findall(text):
        if all(0 <= int(part) <= 255 for part in ip.split(".")):
            entities.append(Entity(type="ip", value=ip, confidence=0.65))
    return entities


def calculate_score(entities: list[dict[str, Any]]) -> int:
    if not entities:
        return 0
    type_weights = {
        "vulnerability": 14,
        "secret_finding": 16,
        "breach": 10,
        "leak_record": 8,
        "profile": 3,
        "account": 3,
        "email": 4,
        "ip": 3,
        "domain": 2,
        "subdomain": 1.5,
        "url": 1,
        "service": 3,
        "wallet": 4,
        "transaction": 1,
        "metadata": 1,
        "location": 5,
        # Prospecção não é exposição do alvo: não pesa no score OPSEC.
        "company": 0,
        "company_site": 0,
    }
    severity_weights = {"info": 0, "low": 1, "medium": 4, "high": 9, "critical": 15}
    points = 0.0
    for entity in entities:
        points += type_weights.get(str(entity.get("type", "")), 1)
        points += severity_weights.get(str(entity.get("severity", "info")).lower(), 0)
    return max(1, min(100, round(100 * (1 - math.exp(-points / 45)))))

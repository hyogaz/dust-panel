from __future__ import annotations

import asyncio
import ipaddress
import socket
from typing import Any

import httpx

from .config import Settings
from .db import Database


async def _resolve_host(host: str) -> list[str]:
    try:
        infos = await asyncio.to_thread(
            socket.getaddrinfo, host, None, socket.AF_UNSPEC, socket.SOCK_STREAM
        )
    except (OSError, UnicodeError):
        return []
    ips: list[str] = []
    for info in infos:
        ip = str(info[4][0])
        if ip not in ips:
            ips.append(ip)
    return ips[:5]


def _public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.is_global


async def geolocate_scan(db: Database, scan_id: str, settings: Settings) -> None:
    """Resolve domain/subdomain entities and geolocate public IPs via ip-api.com.

    This is the one deliberate external lookup for map data; callers only invoke it
    when the scan request sets geolocate=true.
    """
    entities = db.entities_for_scan(scan_id, dedupe=False)
    hosts: dict[str, str] = {}
    for entity in entities:
        if entity["type"] in {"domain", "subdomain"}:
            hosts[str(entity["value"]).lower()] = str(entity["module"])
    for host, module in list(hosts.items())[:50]:
        for ip in await _resolve_host(host):
            db.add_geo_ip_entity(scan_id, module, host, ip)

    entities = db.entities_for_scan(scan_id, dedupe=False)
    ips = sorted({
        str(entity["value"])
        for entity in entities
        if entity["type"] == "ip" and _public_ip(str(entity["value"]))
        and entity.get("lat") is None
    })[:100]
    if not ips:
        return
    fields = "status,message,query,lat,lon,as,country,city"
    payload = [{"query": ip, "fields": fields} for ip in ips]
    try:
        async with httpx.AsyncClient(
            timeout=settings.http_timeout_seconds,
            trust_env=False,
            proxy=settings.http_proxy_url or None,
            verify=settings.http_ca_bundle or True,
        ) as client:
            response = await client.post("http://ip-api.com/batch", json=payload)
            response.raise_for_status()
            rows: Any = response.json()
    except (httpx.HTTPError, ValueError):
        return
    if not isinstance(rows, list):
        return
    for row in rows:
        if not isinstance(row, dict) or row.get("status") != "success":
            continue
        ip = str(row.get("query") or "")
        lat, lng = row.get("lat"), row.get("lon")
        if not ip or not isinstance(lat, (int, float)) or not isinstance(lng, (int, float)):
            continue
        db.update_entity_geo(
            scan_id,
            "ip",
            ip.lower(),
            float(lat),
            float(lng),
            str(row.get("as") or ""),
            str(row.get("country") or ""),
            str(row.get("city") or ""),
        )

from __future__ import annotations

import asyncio
import hashlib
import logging
import time

import httpx

from . import adapters
from .config import Settings
from .db import Database
from .entities import ModuleResult, dedupe_entities
from .geo import geolocate_scan
from .registry import MODULE_BY_ID

logger = logging.getLogger("dust_panel.worker")


def cache_key(
    module: str, target: str, target_type: str, settings: Settings | None = None
) -> str:
    options = ""
    if module == "sherlock_bellingcat" and settings is not None:
        options = f"nsfw={int(settings.sherlock_bellingcat_nsfw)}"
    elif module in {"osm_companies", "company_website"} and settings is not None:
        options = (
            f"radius={settings.company_search_radius_m}"
            f"&limit={settings.company_search_limit}"
        )
    elif module == "sherlock_hackers_arise" and settings is not None:
        # Hash only: proxy values may contain credentials and must not be stored.
        options = hashlib.sha256(
            (settings.sherlock_proxy + "\0" + ",".join(settings.sherlock_sites)).encode()
        ).hexdigest()[:16]
    raw = f"{module}\0{target_type}\0{target.lower()}\0{options}"
    return hashlib.sha256(raw.encode()).hexdigest()


async def execute_module(
    db: Database,
    settings: Settings,
    scan_id: str,
    module: str,
    target: str,
    target_type: str,
    force_refresh: bool,
) -> None:
    key = cache_key(module, target, target_type, settings)
    if not db.claim_run(scan_id, module, key):
        return
    started = time.monotonic()
    try:
        if not force_refresh:
            cached = db.get_cache(key)
            if cached is not None:
                db.finish_run(
                    scan_id, module, "cached", cached, reason="cache 24h",
                    duration_ms=int((time.monotonic() - started) * 1000),
                )
                logger.info("module=%s status=cached results=%s", module, len(cached))
                return
        adapter = adapters.ADAPTERS[module]
        result: ModuleResult = await asyncio.wait_for(
            adapter(target, target_type, settings),
            timeout=settings.module_timeout_seconds + 30,
        )
        entities = dedupe_entities(result.entities, settings.max_results_per_module)
        if result.status == "completed":
            db.set_cache(key, module, target_type, entities, settings.cache_ttl_seconds)
        db.finish_run(
            scan_id, module, result.status, entities, reason=result.reason,
            error=result.error,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
        logger.info(
            "module=%s status=%s results=%s duration_ms=%s",
            module, result.status, len(entities),
            int((time.monotonic() - started) * 1000),
        )
    except TimeoutError:
        db.finish_run(
            scan_id, module, "failed", [], error=f"{module} timed out",
            duration_ms=int((time.monotonic() - started) * 1000),
        )
        logger.warning("module=%s status=failed reason=timeout", module)
    except (httpx.HTTPError, OSError, ValueError) as exc:
        # Exception text can contain URLs; keep only the class name in storage/logs.
        db.finish_run(
            scan_id, module, "failed", [],
            error=f"{module} failed ({type(exc).__name__})",
            duration_ms=int((time.monotonic() - started) * 1000),
        )
        logger.warning("module=%s status=failed error_type=%s", module, type(exc).__name__)
    except Exception as exc:  # noqa: BLE001 - a module must never break the scan
        db.finish_run(
            scan_id, module, "failed", [],
            error=f"{module} failed ({type(exc).__name__})",
            duration_ms=int((time.monotonic() - started) * 1000),
        )
        logger.warning("module=%s status=failed error_type=%s", module, type(exc).__name__)


async def execute_scan(db: Database, settings: Settings, scan_id: str) -> None:
    scan = db.get_scan_row(scan_id)
    if not scan:
        return
    modules = [m for m in db.queued_modules(scan_id) if m in MODULE_BY_ID]
    semaphore = asyncio.Semaphore(4)

    async def run(module: str) -> None:
        async with semaphore:
            await execute_module(
                db, settings, scan_id, module, scan["target"], scan["target_type"],
                bool(scan["force_refresh"]),
            )

    if modules:
        await asyncio.gather(*(run(module) for module in modules))
    if scan["geolocate"]:
        try:
            await geolocate_scan(db, scan_id, settings)
        except Exception as exc:  # noqa: BLE001 - map is best-effort
            logger.warning("geolocation failed error_type=%s", type(exc).__name__)
    db.refresh_scan_status(scan_id)

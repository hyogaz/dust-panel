from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .entities import Entity, calculate_score


def utcnow() -> datetime:
    return datetime.now(UTC)


def iso(value: datetime | None = None) -> str:
    return (value or utcnow()).isoformat()


class Database:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=30000")
        return conn

    def init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    target TEXT NOT NULL,
                    target_type TEXT NOT NULL,
                    status TEXT NOT NULL,
                    authorized INTEGER NOT NULL,
                    active_authorized INTEGER NOT NULL,
                    geolocate INTEGER NOT NULL,
                    force_refresh INTEGER NOT NULL DEFAULT 0,
                    score INTEGER NOT NULL DEFAULT 0,
                    error TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    completed_at TEXT
                );
                CREATE TABLE IF NOT EXISTS module_runs (
                    id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                    module TEXT NOT NULL,
                    status TEXT NOT NULL,
                    reason TEXT NOT NULL DEFAULT '',
                    error TEXT NOT NULL DEFAULT '',
                    result_count INTEGER NOT NULL DEFAULT 0,
                    cache_key TEXT NOT NULL DEFAULT '',
                    started_at TEXT,
                    finished_at TEXT,
                    duration_ms INTEGER,
                    UNIQUE(scan_id, module)
                );
                CREATE TABLE IF NOT EXISTS entities (
                    id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                    module TEXT NOT NULL,
                    type TEXT NOT NULL,
                    value TEXT NOT NULL,
                    normalized TEXT NOT NULL,
                    label TEXT NOT NULL DEFAULT '',
                    url TEXT NOT NULL DEFAULT '',
                    confidence REAL NOT NULL DEFAULT 0.7,
                    severity TEXT NOT NULL DEFAULT 'info',
                    relation TEXT NOT NULL DEFAULT 'found_by',
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    lat REAL,
                    lng REAL,
                    asn TEXT NOT NULL DEFAULT '',
                    country TEXT NOT NULL DEFAULT '',
                    city TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    UNIQUE(scan_id, module, type, normalized)
                );
                CREATE TABLE IF NOT EXISTS module_cache (
                    cache_key TEXT PRIMARY KEY,
                    module TEXT NOT NULL,
                    target_type TEXT NOT NULL,
                    entities_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_runs_scan ON module_runs(scan_id);
                CREATE INDEX IF NOT EXISTS idx_runs_status ON module_runs(status);
                CREATE INDEX IF NOT EXISTS idx_entities_scan ON entities(scan_id);
                CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at DESC);
                """
            )

    def create_scan(
        self,
        target: str,
        target_type: str,
        modules: list[str],
        authorized: bool,
        active_authorized: bool,
        geolocate: bool,
        force_refresh: bool,
        initial_statuses: dict[str, tuple[str, str]] | None = None,
    ) -> str:
        scan_id = str(uuid.uuid4())
        now = iso()
        initial_statuses = initial_statuses or {}
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO scans
                (id,target,target_type,status,authorized,active_authorized,geolocate,
                 force_refresh,created_at,updated_at)
                VALUES (?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    scan_id,
                    target,
                    target_type,
                    "queued",
                    int(authorized),
                    int(active_authorized),
                    int(geolocate),
                    int(force_refresh),
                    now,
                    now,
                ),
            )
            for module in modules:
                status, reason = initial_statuses.get(module, ("queued", ""))
                conn.execute(
                    """
                    INSERT INTO module_runs
                    (id,scan_id,module,status,reason,finished_at)
                    VALUES (?,?,?,?,?,?)
                    """,
                    (
                        str(uuid.uuid4()),
                        scan_id,
                        module,
                        status,
                        reason,
                        now if status != "queued" else None,
                    ),
                )
        return scan_id

    def get_scan_row(self, scan_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        return dict(row) if row else None

    def list_scans(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT s.*,
                  (SELECT COUNT(*) FROM module_runs r WHERE r.scan_id=s.id) AS module_count,
                  (SELECT COUNT(*) FROM entities e WHERE e.scan_id=s.id) AS entity_count
                FROM scans s ORDER BY s.created_at DESC LIMIT ?
                """,
                (max(1, min(limit, 200)),),
            ).fetchall()
        return [self._scan_summary(dict(row)) for row in rows]

    def delete_scan(self, scan_id: str) -> bool:
        with self.connect() as conn:
            cursor = conn.execute("DELETE FROM scans WHERE id=?", (scan_id,))
            return cursor.rowcount > 0

    def queued_scan_ids(self, limit: int = 20) -> list[str]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT DISTINCT scan_id FROM module_runs
                WHERE status='queued' ORDER BY scan_id LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [row[0] for row in rows]

    def claim_run(self, scan_id: str, module: str, cache_key: str) -> bool:
        now = iso()
        with self.connect() as conn:
            cursor = conn.execute(
                """
                UPDATE module_runs
                SET status='running', started_at=?, cache_key=?, reason='', error=''
                WHERE scan_id=? AND module=? AND status='queued'
                """,
                (now, cache_key, scan_id, module),
            )
            if cursor.rowcount:
                conn.execute(
                    "UPDATE scans SET status='running', updated_at=? WHERE id=?",
                    (now, scan_id),
                )
            return cursor.rowcount > 0

    def queued_modules(self, scan_id: str) -> list[str]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT module FROM module_runs WHERE scan_id=? AND status='queued'",
                (scan_id,),
            ).fetchall()
        return [row[0] for row in rows]

    def finish_run(
        self,
        scan_id: str,
        module: str,
        status: str,
        entities: list[Entity],
        reason: str = "",
        error: str = "",
        duration_ms: int | None = None,
    ) -> None:
        now = iso()
        with self.connect() as conn:
            for entity in entities:
                data = entity.to_dict()
                conn.execute(
                    """
                    INSERT INTO entities
                    (id,scan_id,module,type,value,normalized,label,url,confidence,severity,
                     relation,metadata_json,lat,lng,asn,country,city,created_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(scan_id,module,type,normalized) DO UPDATE SET
                      label=excluded.label,url=excluded.url,confidence=excluded.confidence,
                      severity=excluded.severity,relation=excluded.relation,
                      metadata_json=excluded.metadata_json,lat=excluded.lat,lng=excluded.lng,
                      asn=excluded.asn,country=excluded.country,city=excluded.city
                    """,
                    (
                        str(uuid.uuid4()),
                        scan_id,
                        module,
                        data["type"],
                        data["value"],
                        entity.normalized,
                        data["label"],
                        data["url"],
                        data["confidence"],
                        data["severity"],
                        data["relation"],
                        json.dumps(data["metadata"], ensure_ascii=False),
                        data["lat"],
                        data["lng"],
                        data["asn"],
                        data["country"],
                        data["city"],
                        now,
                    ),
                )
            conn.execute(
                """
                UPDATE module_runs
                SET status=?,reason=?,error=?,result_count=?,finished_at=?,duration_ms=?
                WHERE scan_id=? AND module=?
                """,
                (status, reason, error, len(entities), now, duration_ms, scan_id, module),
            )
            conn.execute("UPDATE scans SET updated_at=? WHERE id=?", (now, scan_id))

    def get_cache(self, cache_key: str) -> list[Entity] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT entities_json,expires_at FROM module_cache WHERE cache_key=?",
                (cache_key,),
            ).fetchone()
            if not row:
                return None
            if datetime.fromisoformat(row["expires_at"]) <= utcnow():
                conn.execute("DELETE FROM module_cache WHERE cache_key=?", (cache_key,))
                return None
            raw = json.loads(row["entities_json"])
        return [Entity.from_dict(item) for item in raw]

    def set_cache(
        self,
        cache_key: str,
        module: str,
        target_type: str,
        entities: list[Entity],
        ttl_seconds: int,
    ) -> None:
        now = utcnow()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO module_cache
                (cache_key,module,target_type,entities_json,created_at,expires_at)
                VALUES (?,?,?,?,?,?)
                ON CONFLICT(cache_key) DO UPDATE SET
                  entities_json=excluded.entities_json,created_at=excluded.created_at,
                  expires_at=excluded.expires_at
                """,
                (
                    cache_key,
                    module,
                    target_type,
                    json.dumps([entity.to_dict() for entity in entities], ensure_ascii=False),
                    iso(now),
                    iso(now + timedelta(seconds=ttl_seconds)),
                ),
            )

    def entities_for_scan(self, scan_id: str, dedupe: bool = True) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM entities WHERE scan_id=? ORDER BY type,value,module",
                (scan_id,),
            ).fetchall()
        entities: list[dict[str, Any]] = []
        by_key: dict[tuple[str, str], dict[str, Any]] = {}
        for row in rows:
            item = dict(row)
            item["metadata"] = json.loads(item.pop("metadata_json") or "{}")
            item["modules"] = [item["module"]]
            item["tool"] = item["module"]
            if not dedupe:
                entities.append(item)
                continue
            key = (item["type"], item["normalized"])
            existing = by_key.get(key)
            if existing is None:
                by_key[key] = item
                entities.append(item)
            else:
                if item["module"] not in existing["modules"]:
                    existing["modules"].append(item["module"])
                existing["confidence"] = max(existing["confidence"], item["confidence"])
                existing["metadata"] = {**item["metadata"], **existing["metadata"]}
                for field in ("url", "asn", "country", "city"):
                    if not existing.get(field) and item.get(field):
                        existing[field] = item[field]
                if existing.get("lat") is None and item.get("lat") is not None:
                    existing["lat"], existing["lng"] = item["lat"], item["lng"]
        return entities

    def update_entity_geo(
        self,
        scan_id: str,
        entity_type: str,
        normalized: str,
        lat: float,
        lng: float,
        asn: str,
        country: str,
        city: str,
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE entities SET lat=?,lng=?,asn=?,country=?,city=?
                WHERE scan_id=? AND type=? AND normalized=?
                """,
                (lat, lng, asn, country, city, scan_id, entity_type, normalized),
            )

    def add_geo_ip_entity(
        self, scan_id: str, module: str, hostname: str, ip: str
    ) -> None:
        entity = Entity(
            type="ip",
            value=ip,
            label=ip,
            confidence=0.9,
            relation="resolves_to",
            metadata={"hostname": hostname},
        )
        now = iso()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO entities
                (id,scan_id,module,type,value,normalized,label,url,confidence,severity,
                 relation,metadata_json,created_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(scan_id,module,type,normalized) DO NOTHING
                """,
                (
                    str(uuid.uuid4()),
                    scan_id,
                    module,
                    "ip",
                    ip,
                    entity.normalized,
                    ip,
                    "",
                    0.9,
                    "info",
                    "resolves_to",
                    json.dumps(entity.metadata),
                    now,
                ),
            )

    def refresh_scan_status(self, scan_id: str) -> dict[str, Any] | None:
        scan = self.get_scan_row(scan_id)
        if not scan:
            return None
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT status FROM module_runs WHERE scan_id=?", (scan_id,)
            ).fetchall()
        statuses = [row[0] for row in rows]
        entities = self.entities_for_scan(scan_id)
        score = calculate_score(entities)
        now = iso()
        if any(status in {"queued", "running"} for status in statuses):
            status = "running" if "running" in statuses else "queued"
            completed_at = None
        elif any(status == "failed" for status in statuses):
            status = "partial"
            completed_at = now
        else:
            status = "completed"
            completed_at = now
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE scans SET status=?,score=?,updated_at=?,completed_at=?
                WHERE id=?
                """,
                (status, score, now, completed_at, scan_id),
            )
        return self.get_scan_detail(scan_id)

    def get_scan_detail(self, scan_id: str) -> dict[str, Any] | None:
        scan = self.get_scan_row(scan_id)
        if not scan:
            return None
        with self.connect() as conn:
            runs = conn.execute(
                "SELECT * FROM module_runs WHERE scan_id=? ORDER BY module", (scan_id,)
            ).fetchall()
        entities = self.entities_for_scan(scan_id)
        detail = self._scan_summary(scan)
        detail.update(
            {
                "modules": [dict(row) for row in runs],
                "entities": entities,
                "results": entities,
                "entity_count": len(entities),
                "score": scan["score"],
            }
        )
        return detail

    @staticmethod
    def _scan_summary(scan: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": scan["id"],
            "target": scan["target"],
            "target_type": scan["target_type"],
            "status": scan["status"],
            "authorized": bool(scan["authorized"]),
            "active_authorized": bool(scan["active_authorized"]),
            "geolocate": bool(scan["geolocate"]),
            "score": scan["score"],
            "opsec_score": scan["score"],
            "error": scan.get("error", ""),
            "created_at": scan["created_at"],
            "updated_at": scan["updated_at"],
            "completed_at": scan.get("completed_at"),
            "module_count": scan.get("module_count"),
            "entity_count": scan.get("entity_count"),
        }

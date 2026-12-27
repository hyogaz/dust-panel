from __future__ import annotations

import asyncio
import logging
import os
import tempfile
from pathlib import Path
from typing import Annotated, Any

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field

from .adapters import exiftool_file
from .config import Settings
from .db import Database
from .registry import MODULE_BY_ID, MODULES, compatible_modules, module_availability
from .security import (
    LoginRateLimiter,
    auth_configured,
    create_access_token,
    verify_access_token,
    verify_password,
)
from .service import execute_scan
from .targets import classify_target

logger = logging.getLogger("dust_panel.api")


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=1024)


class ScanRequest(BaseModel):
    target: str = Field(min_length=1, max_length=2048)
    modules: list[str] | None = None
    authorized: bool = False
    active_authorized: bool = False
    geolocate: bool = True
    force_refresh: bool = False


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    db = Database(settings.database_path)
    limiter = LoginRateLimiter(settings.login_rate_limit, settings.login_rate_window_seconds)
    background_tasks: set[asyncio.Task[Any]] = set()

    app = FastAPI(
        title="Dust Panel API",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = settings
    app.state.db = db
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.middleware("http")
    async def auth_and_security_headers(request: Request, call_next: Any) -> Any:
        path = request.url.path
        if path.startswith("/api/") and path != "/api/login" and request.method != "OPTIONS":
            authorization = request.headers.get("authorization", "")
            scheme, _, token = authorization.partition(" ")
            if scheme.lower() != "bearer" or not verify_access_token(token.strip(), settings):
                return JSONResponse(
                    status_code=401,
                    content={"detail": "unauthorized"},
                    headers={"WWW-Authenticate": "Bearer"},
                )
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    def schedule(scan_id: str) -> None:
        if settings.execution_mode != "inline":
            return
        task = asyncio.create_task(execute_scan(db, settings, scan_id))
        background_tasks.add(task)
        task.add_done_callback(background_tasks.discard)

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/api/login")
    async def login(payload: LoginRequest, request: Request) -> dict[str, Any]:
        client = request.client.host if request.client else "unknown"
        if not limiter.allow(client):
            raise HTTPException(status_code=429, detail="too many login attempts")
        if not auth_configured(settings):
            raise HTTPException(status_code=503, detail="authentication is not configured")
        username_ok = payload.username == settings.app_username
        password_ok = verify_password(payload.password, settings)
        if not (username_ok and password_ok):
            raise HTTPException(status_code=401, detail="invalid credentials")
        return {
            "access_token": create_access_token(settings),
            "token_type": "bearer",
            "expires_in": settings.jwt_expires_seconds,
        }

    @app.get("/api/modules")
    async def modules() -> dict[str, Any]:
        return {"modules": [module_availability(spec, settings) for spec in MODULES]}

    @app.post("/api/scans", status_code=201)
    async def create_scan(payload: ScanRequest) -> dict[str, Any]:
        if not payload.authorized:
            raise HTTPException(
                status_code=403,
                detail="authorized=true is required: only scan targets you own or are authorized to assess",
            )
        try:
            target_type, target = classify_target(payload.target)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        requested = payload.modules or compatible_modules(target_type)
        # Preserve order and remove duplicates.
        requested = list(dict.fromkeys(requested))
        unknown = [module for module in requested if module not in MODULE_BY_ID]
        if unknown:
            raise HTTPException(status_code=422, detail=f"unknown modules: {', '.join(unknown)}")
        if not requested:
            raise HTTPException(status_code=422, detail="no modules selected")

        initial_statuses: dict[str, tuple[str, str]] = {}
        for module in requested:
            spec = MODULE_BY_ID[module]
            if target_type not in spec.target_types:
                initial_statuses[module] = (
                    "skipped", f"incompatible target type: {target_type}"
                )
            elif spec.active and not settings.allow_active_scan:
                initial_statuses[module] = ("skipped", "active scan disabled by server")
            elif spec.active and not payload.active_authorized:
                initial_statuses[module] = ("skipped", "active scan not authorized")

        scan_id = db.create_scan(
            target=target,
            target_type=target_type,
            modules=requested,
            authorized=True,
            active_authorized=payload.active_authorized,
            geolocate=payload.geolocate,
            force_refresh=payload.force_refresh,
            initial_statuses=initial_statuses,
        )
        db.refresh_scan_status(scan_id)
        schedule(scan_id)
        detail = db.get_scan_detail(scan_id)
        assert detail is not None
        return detail

    @app.get("/api/scans")
    async def list_scans(limit: int = 50) -> dict[str, Any]:
        return {"scans": db.list_scans(limit)}

    @app.get("/api/scans/{scan_id}")
    async def get_scan(scan_id: str) -> dict[str, Any]:
        detail = db.refresh_scan_status(scan_id)
        if not detail:
            raise HTTPException(status_code=404, detail="scan not found")
        return detail

    @app.delete("/api/scans/{scan_id}", status_code=204)
    async def delete_scan(scan_id: str) -> Response:
        if not db.delete_scan(scan_id):
            raise HTTPException(status_code=404, detail="scan not found")
        return Response(status_code=204)

    @app.get("/api/scans/{scan_id}/map")
    async def scan_map(scan_id: str) -> list[dict[str, Any]]:
        if not db.get_scan_row(scan_id):
            raise HTTPException(status_code=404, detail="scan not found")
        points: list[dict[str, Any]] = []
        for entity in db.entities_for_scan(scan_id):
            if entity.get("lat") is None or entity.get("lng") is None:
                continue
            points.append(
                {
                    "lat": entity["lat"],
                    "lng": entity["lng"],
                    "ip": entity["value"] if entity["type"] == "ip" else "",
                    "asn": entity.get("asn", ""),
                    "tool": entity.get("tool", ""),
                    "tools": entity.get("modules", []),
                    "type": entity["type"],
                    "label": entity.get("label", ""),
                    "value": entity["value"],
                    "country": entity.get("country", ""),
                    "city": entity.get("city", ""),
                    "url": entity.get("url", ""),
                    "address": (entity.get("metadata") or {}).get("address", ""),
                    "phone": (entity.get("metadata") or {}).get("phone", ""),
                    "website": (entity.get("metadata") or {}).get("website", ""),
                    "category": (entity.get("metadata") or {}).get("category", ""),
                    "opportunity_score": (entity.get("metadata") or {}).get(
                        "opportunity_score"
                    ),
                }
            )
        return points

    @app.get("/api/scans/{scan_id}/graph")
    async def scan_graph(scan_id: str) -> dict[str, Any]:
        scan = db.get_scan_row(scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail="scan not found")
        nodes: list[dict[str, Any]] = [
            {
                "id": "target",
                "type": scan["target_type"],
                "label": scan["target"],
                "value": scan["target"],
                "data": {"label": scan["target"], "type": scan["target_type"], "target": True},
            }
        ]
        edges: list[dict[str, Any]] = []
        for index, entity in enumerate(db.entities_for_scan(scan_id)[:500]):
            node_id = f"entity-{index}"
            nodes.append(
                {
                    "id": node_id,
                    "type": entity["type"],
                    "label": entity.get("label") or entity["value"],
                    "value": entity["value"],
                    "url": entity.get("url", ""),
                    "severity": entity.get("severity", "info"),
                    "modules": entity.get("modules", []),
                    "data": {
                        "label": entity.get("label") or entity["value"],
                        "type": entity["type"],
                        "value": entity["value"],
                        "url": entity.get("url", ""),
                        "severity": entity.get("severity", "info"),
                        "modules": entity.get("modules", []),
                    },
                }
            )
            edges.append(
                {
                    "id": f"edge-{index}",
                    "source": "target",
                    "target": node_id,
                    "label": entity.get("relation", "found_by"),
                    "relation": entity.get("relation", "found_by"),
                }
            )
        return {"nodes": nodes, "edges": edges}

    @app.post("/api/exif", status_code=201)
    async def upload_exif(
        file: Annotated[UploadFile, File(...)],
        authorized: Annotated[bool, Form()] = False,
    ) -> dict[str, Any]:
        if not authorized:
            raise HTTPException(status_code=403, detail="authorized=true is required")
        filename = Path(file.filename or "upload").name
        suffix = Path(filename).suffix[:16]
        total = 0
        with tempfile.NamedTemporaryFile(prefix="dust-exif-", suffix=suffix, delete=False) as tmp:
            tmp_path = Path(tmp.name)
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > settings.max_upload_bytes:
                    tmp_path.unlink(missing_ok=True)
                    raise HTTPException(status_code=413, detail="file too large")
                tmp.write(chunk)
        try:
            result = await exiftool_file(tmp_path, filename, settings)
        finally:
            tmp_path.unlink(missing_ok=True)
            await file.close()
        scan_id = db.create_scan(
            target=filename,
            target_type="file",
            modules=["exiftool"],
            authorized=True,
            active_authorized=False,
            geolocate=False,
            force_refresh=True,
        )
        # The upload is processed synchronously; claim then finish the run.
        db.claim_run(scan_id, "exiftool", "")
        db.finish_run(
            scan_id, "exiftool", result.status, result.entities,
            reason=result.reason, error=result.error,
        )
        detail = db.refresh_scan_status(scan_id)
        assert detail is not None
        return detail

    return app


app = create_app()

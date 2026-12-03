"""FastAPI application for the offline edge-HTTPS chain planner."""

from __future__ import annotations

import logging
import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from . import __version__
from .openssl_verify import OpenSSLVerifier
from .schemas import PlanRequest, PlanResponse
from .service import APIError, debug_traceback, plan_chain

logger = logging.getLogger("chain_planner")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

STATIC_DIR = Path(__file__).resolve().parent / "static"

app = FastAPI(
    title="Edge HTTPS Chain Planner",
    version=__version__,
    description=(
        "Offline API for rotating an edge HTTPS gateway root certificate. "
        "Given the domain, activation instant, leaf certificate, up to 12 "
        "candidate intermediate/cross certificates, each terminal group's "
        "trust roots and a whole-chain DER byte cap, the service returns the "
        "minimum-DER ordered PEM chain that OpenSSL verifies for every group "
        "(validity at activation time, TLS server purpose, hostname). If no "
        "common chain exists it reports per-group standalone feasibility."
    ),
    # /docs is served below with vendored Swagger UI assets so the page works
    # on an air-gapped operator network (no CDN dependency).
    docs_url=None,
)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/docs", include_in_schema=False, summary="Offline Swagger UI")
def docs_page():
    return get_swagger_ui_html(
        openapi_url="/openapi.json",
        title=f"{app.title} {__version__} - /docs",
        swagger_js_url="/static/swagger/swagger-ui-bundle.js",
        swagger_css_url="/static/swagger/swagger-ui.css",
        swagger_favicon_url="/static/swagger/favicon-32x32.png",
    )


@app.exception_handler(APIError)
async def api_error_handler(_request, exc: APIError) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": {
                "code": exc.code,
                "message": exc.message,
                "details": exc.details,
            }
        },
    )


@app.exception_handler(Exception)
async def unhandled_error_handler(_request, exc: Exception) -> JSONResponse:
    logger.error("unhandled error: %s\n%s", exc, debug_traceback(exc))
    return JSONResponse(
        status_code=500,
        content={
            "error": {
                "code": "INTERNAL_ERROR",
                "message": "internal planning error; see server logs",
            }
        },
    )


@app.get("/healthz", tags=["meta"], summary="Liveness/readiness probe")
def healthz() -> dict:
    verifier = OpenSSLVerifier(binary=os.environ.get("OPENSSL_BIN", "openssl"))
    return {"status": "ok", "service": "edge-chain-planner", "version": __version__,
            "openssl": verifier.version}


@app.get("/", tags=["meta"], summary="Service pointer")
def root() -> dict:
    return {
        "service": "edge-chain-planner",
        "version": __version__,
        "docs": "/docs",
        "openapi": "/openapi.json",
        "endpoint": "POST /api/v1/chain/plan",
    }


@app.post(
    "/api/v1/chain/plan",
    response_model=PlanResponse,
    tags=["chain planning"],
    summary="Plan the minimum-byte common PEM chain",
)
def plan(request: PlanRequest) -> PlanResponse:
    result = plan_chain(request)
    return PlanResponse.model_validate(result)

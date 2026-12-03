"""FastAPI application for the offline edge-HTTPS chain planner."""

from __future__ import annotations

import logging
import os
from pathlib import Path

from fastapi import FastAPI, Response
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from . import __version__
from .ocsp_staple import (
    OcspError,
    OcspStapleStore,
    decode_der_b64,
    normalize_fingerprint,
)
from .openssl_verify import OpenSSLVerifier
from .schemas import (
    OcspSubmitRequest,
    OcspSubmitResponse,
    PlanRequest,
    PlanResponse,
)
from .service import APIError, debug_traceback, plan_chain

logger = logging.getLogger("chain_planner")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

STATIC_DIR = Path(__file__).resolve().parent / "static"

# Persistent OCSP staple store (restored on startup; survives restarts).
OCSP_STORE_DIR = Path(os.environ.get("OCSP_STORE_DIR", "./data/ocsp-store"))
ocsp_store = OcspStapleStore(OCSP_STORE_DIR)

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
        "common chain exists it reports per-group standalone feasibility.\n\n"
        "It also keeps the gateway's OCSP staples: operators submit the leaf "
        "certificate, its direct issuing CA and a single-certificate OCSP "
        "response; the service verifies issuance, CertID, the CA signature "
        "and the thisUpdate/nextUpdate window, stores only the newest "
        "response per leaf (persistent across restarts), and the gateway "
        "fetches the raw DER by leaf SHA-256 fingerprint while it is good "
        "and unexpired."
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


@app.exception_handler(OcspError)
async def ocsp_error_handler(_request, exc: OcspError) -> JSONResponse:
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
            "openssl": verifier.version,
            "ocsp_staples_stored": len(ocsp_store)}


@app.get("/", tags=["meta"], summary="Service pointer")
def root() -> dict:
    return {
        "service": "edge-chain-planner",
        "version": __version__,
        "docs": "/docs",
        "openapi": "/openapi.json",
        "endpoints": [
            "POST /api/v1/chain/plan",
            "POST /api/v1/ocsp/staples",
            "GET /api/v1/ocsp/staples/{leaf_sha256}",
        ],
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


# ---------------------------------------------------------------------------
# OCSP stapling
# ---------------------------------------------------------------------------


@app.post(
    "/api/v1/ocsp/staples",
    response_model=OcspSubmitResponse,
    tags=["ocsp stapling"],
    summary="Submit a single-certificate OCSP response for stapling",
    description=(
        "Operator intake endpoint. Verifies the leaf's issuance relationship "
        "with the supplied direct CA, the OCSP CertID, the CA's signature on "
        "the response and the thisUpdate/nextUpdate window, then keeps the "
        "response with the newest thisUpdate per leaf. A byte-identical "
        "retransmission of the stored thisUpdate is accepted idempotently; a "
        "different response with the same or an older thisUpdate is rejected "
        "and the stored record is preserved. Verification failures never "
        "disturb the stored record. Status codes: 201 first staple stored, "
        "200 newer staple stored or identical retransmission, 400 invalid "
        "input/verification failure, 409 stale/conflicting thisUpdate, "
        "500 persistence failure (previous record kept)."
    ),
)
def submit_ocsp_staple(request: OcspSubmitRequest, response: Response) -> OcspSubmitResponse:
    der = decode_der_b64(request.ocsp_response_der)
    verified, outcome, record, stored = ocsp_store.submit(
        request.leaf_certificate,
        request.issuer_certificate,
        der,
    )
    if outcome == "stored_new":
        response.status_code = 201
    return OcspSubmitResponse(
        leaf_sha256=record.leaf_sha256,
        stored=stored,
        outcome=outcome,
        record=record.to_dto(),
        verification=verified.checks,
    )


@app.get(
    "/api/v1/ocsp/staples/{leaf_sha256}",
    tags=["ocsp stapling"],
    summary="Fetch the current staple for the TLS handshake (raw DER)",
    description=(
        "Gateway endpoint. Returns the raw DER of the newest stored OCSP "
        "response for the leaf (identified by the SHA-256 of its DER) — but "
        "only while that response's status is good and its nextUpdate has not "
        "passed. A stored revoked/unknown response or an expired one stops "
        "issuance with 409; an unknown fingerprint gives 404. Metadata is "
        "returned in X-OCSP-* response headers."
    ),
    responses={
        200: {
            "content": {"application/ocsp-response": {}},
            "description": "Raw DER of the current good, unexpired OCSP response.",
        },
        400: {"description": "Malformed fingerprint."},
        404: {"description": "No staple stored for this leaf."},
        409: {"description": "Latest staple is revoked, unknown or expired; not served."},
    },
)
def get_ocsp_staple(leaf_sha256: str) -> Response:
    fingerprint = normalize_fingerprint(leaf_sha256)
    record = ocsp_store.servable_record(fingerprint)
    dto = record.to_dto()
    return Response(
        content=record.der,
        media_type="application/ocsp-response",
        headers={
            "X-OCSP-Leaf-SHA256": record.leaf_sha256,
            "X-OCSP-Cert-Status": record.certificate_status,
            "X-OCSP-This-Update": dto["this_update"],
            "X-OCSP-Next-Update": dto["next_update"],
            "X-OCSP-DER-SHA256": record.der_sha256,
        },
    )

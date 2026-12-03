"""Pydantic schemas for the chain-planning API."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class GroupInput(BaseModel):
    name: str = Field(
        min_length=1,
        max_length=100,
        description="Terminal group name, e.g. 'legacy-android' or 'new-ios'.",
    )
    trust_roots: list[str] = Field(
        min_length=1,
        description=(
            "PEM-encoded trusted root certificates for this group. Each string "
            "is one PEM certificate (a string may also contain several PEM blocks)."
            " OpenSSL verifies chains using ONLY these roots."
        ),
    )
    max_chain_bytes: int | None = Field(
        default=None,
        gt=0,
        le=10_000_000,
        description=(
            "Optional per-group cap on the total DER bytes of the whole deployed "
            "chain. When omitted the top-level max_chain_bytes (the shared limit) "
            "applies."
        ),
    )


class PlanRequest(BaseModel):
    domain: str = Field(
        min_length=1,
        max_length=253,
        description="TLS server DNS name that the leaf certificate must cover.",
    )
    activation_time: str | int | float = Field(
        description=(
            "Moment the new chain becomes active. ISO-8601 string "
            "('2026-12-02T00:00:00Z', offset allowed; naive is treated as UTC) "
            "or Unix epoch seconds (number or numeric string). Certificate "
            "validity is checked at this instant with `openssl verify -attime`."
        ),
    )
    max_chain_bytes: int = Field(
        gt=0,
        le=10_000_000,
        description=(
            "Shared byte cap for the whole ordered PEM chain, measured as the "
            "sum of DER bytes of the leaf and every selected intermediate."
        ),
    )
    leaf_certificate: str = Field(
        min_length=1,
        description="PEM-encoded leaf (server) certificate. It is always the first block of the deployed chain.",
    )
    intermediate_certificates: list[str] = Field(
        default_factory=list,
        max_length=12,
        description=(
            "Up to 12 PEM candidate intermediate/cross certificates. Cross-signed "
            "certificates with identical subject and public key but different "
            "issuer/signature are treated as separate candidates."
        ),
    )
    groups: list[GroupInput] = Field(min_length=1, max_length=32)

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "domain": "gsb-example.test",
                    "activation_time": "2026-12-02T15:30:00Z",
                    "max_chain_bytes": 20000,
                    "leaf_certificate": "-----BEGIN CERTIFICATE-----\nMIIB...(run scripts/make_fixtures.sh for a real leaf PEM)...\n-----END CERTIFICATE-----",
                    "intermediate_certificates": [
                        "-----BEGIN CERTIFICATE-----\nMIIB...(candidate intermediate or cross cert PEM)...\n-----END CERTIFICATE-----"
                    ],
                    "groups": [
                        {
                            "name": "legacy-terminals",
                            "trust_roots": [
                                "-----BEGIN CERTIFICATE-----\nMIIB...(old root PEM)...\n-----END CERTIFICATE-----"
                            ],
                        },
                        {
                            "name": "new-terminals",
                            "trust_roots": [
                                "-----BEGIN CERTIFICATE-----\nMIIB...(new root PEM)...\n-----END CERTIFICATE-----"
                            ],
                        },
                    ],
                }
            ]
        }
    }


class ActivationEcho(BaseModel):
    input: str | int | float
    iso_utc: str
    epoch_seconds: int


class CertDTO(BaseModel):
    role: str
    position: int | None = None
    candidate_index: int | None = None
    subject: str
    issuer: str
    common_name: str
    serial_number: str
    not_before: str
    not_after: str
    der_bytes: int
    sha256: str


class VerificationDTO(BaseModel):
    ok: bool
    returncode: int | None = None
    timed_out: bool = False
    command: list[str] = []
    output: str = ""
    openssl_version: str = ""
    error: str | None = None


class GroupVerificationDTO(BaseModel):
    group: str
    limit_bytes: int
    trusted_root_subjects: list[str]
    verification: VerificationDTO


class GroupPlanDTO(BaseModel):
    group: str
    limit_bytes: int
    shared_limit_bytes: int
    within_shared_limit: bool
    individually_configurable: bool
    chain: str | None = None
    chain_der_bytes: int | None = None
    certificate_count: int | None = None
    selected_certificates: list[CertDTO] = []
    verification: VerificationDTO | None = None
    unconstrained_min_chain_bytes: int | None = None
    searched_sequences: int = 0
    failure: dict[str, Any] | None = None
    diagnostic_verification: VerificationDTO | None = None


class IgnoredCertDTO(BaseModel):
    candidate_index: int
    subject: str
    issuer: str
    sha256: str
    der_bytes: int
    reason: str


class SearchStatsDTO(BaseModel):
    common_sequences_explored: int = 0
    common_pushed: int = 0
    common_truncated: bool = False
    openssl_invocations: int = 0
    candidates_total: int = 0
    candidates_usable: int = 0
    ignored_certificates: list[IgnoredCertDTO] = []


class PlanResponse(BaseModel):
    status: Literal["common_chain_found", "no_common_chain"]
    domain: str
    activation_time: ActivationEcho
    shared_limit_bytes: int
    #: Binding cap for the common chain = min(shared cap, every group cap).
    cap_bytes: int
    chain: str | None = None
    chain_der_bytes: int | None = None
    certificate_count: int | None = None
    selected_certificates: list[CertDTO] = []
    group_results: list[GroupVerificationDTO] = []
    group_plans: list[GroupPlanDTO] = []
    group_standalone_minimums: list[GroupPlanDTO] = []
    search: SearchStatsDTO
    notes: list[str] = []


# ---------------------------------------------------------------------------
# OCSP stapling
# ---------------------------------------------------------------------------


class OcspSubmitRequest(BaseModel):
    leaf_certificate: str = Field(
        min_length=1,
        description=(
            "PEM-encoded leaf (server) certificate the staple is for — exactly "
            "one certificate, the same one the gateway deploys in its chain."
        ),
    )
    issuer_certificate: str = Field(
        min_length=1,
        description=(
            "PEM-encoded certificate of the leaf's DIRECT issuing CA — exactly "
            "one certificate. The leaf's issuance relationship, the OCSP CertID "
            "and the OCSP response signature are all checked against it."
        ),
    )
    ocsp_response_der: str = Field(
        min_length=1,
        max_length=200_000,
        description=(
            "Base64 (standard alphabet, whitespace tolerated) of the DER-encoded "
            "OCSP response. It must be successful, contain exactly one "
            "SingleResponse for this leaf, be signed by the direct CA, and "
            "satisfy thisUpdate <= now < nextUpdate (nextUpdate is mandatory)."
        ),
    )

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "leaf_certificate": "-----BEGIN CERTIFICATE-----\nMIIB...(leaf PEM)...\n-----END CERTIFICATE-----",
                    "issuer_certificate": "-----BEGIN CERTIFICATE-----\nMIIB...(direct issuing CA PEM)...\n-----END CERTIFICATE-----",
                    "ocsp_response_der": "MIIB...(base64 of the DER OCSP response)...",
                }
            ]
        }
    }


class OcspVerificationDTO(BaseModel):
    response_status: str
    single_response_count: int
    leaf_issued_by_ca: bool
    certid_matches: bool
    ca_signature_valid: bool
    this_update_reached: bool
    next_update_in_future: bool
    certid_hash_algorithm: str
    signature_algorithm: str
    embedded_certificates: int
    verified_at: str


class OcspRecordDTO(BaseModel):
    leaf_sha256: str
    leaf_subject: str
    leaf_issuer: str
    leaf_serial_number: str
    issuer_subject: str
    certificate_status: str
    this_update: str
    this_update_epoch: int
    next_update: str
    next_update_epoch: int
    produced_at: str | None = None
    responder_id: str | None = None
    revocation_time: str | None = None
    revocation_reason: str | None = None
    ocsp_der_sha256: str
    ocsp_der_bytes: int
    stored_at: str


class OcspSubmitResponse(BaseModel):
    leaf_sha256: str = Field(description="SHA-256 of the leaf DER; the gateway queries staples with this fingerprint.")
    stored: bool = Field(
        description=(
            "true when the store changed (stored_new / replaced_with_newer); "
            "false for an accepted byte-identical retransmission."
        )
    )
    outcome: Literal["stored_new", "replaced_with_newer", "duplicate_identical"]
    record: OcspRecordDTO
    verification: OcspVerificationDTO

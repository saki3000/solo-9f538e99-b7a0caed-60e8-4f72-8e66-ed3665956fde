"""Certificate parsing, metadata and issuance-link helpers.

The planner uses :mod:`cryptography` only to read PEM/DER certificates and to
test the *cryptographic issuance edge* between two adjacent chain certificates
(subject/issuer name equality plus signature verification).  Final acceptance
for every terminal group is always performed by the OpenSSL CLI
(see :mod:`app.openssl_verify`) on the exact PEM chain that the API returns.

Cross-signed certificates that share the same subject name *and* public key but
have different issuers/signatures are distinct PEM/DER blobs, so every
certificate is identified by its DER SHA-256 and participates in the search as
its own node.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

PEM_BLOCK_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
    re.DOTALL,
)

MAX_DOMAIN_LEN = 253


class PEMError(ValueError):
    """Raised when supplied PEM data cannot be parsed as an X.509 certificate."""


class RequestInputError(ValueError):
    """Raised for semantically invalid request fields (mapped to HTTP 400)."""


def normalize_pem_block(raw: str) -> str:
    """Canonicalize one PEM block: strip per-line whitespace, LF endings."""
    lines = [line.strip() for line in raw.replace("\r\n", "\n").split("\n")]
    lines = [line for line in lines if line]
    if not lines or lines[0] != "-----BEGIN CERTIFICATE-----":
        raise PEMError("not a CERTIFICATE PEM block")
    if lines[-1] != "-----END CERTIFICATE-----":
        raise PEMError("PEM block is missing its END marker")
    return "\n".join(lines) + "\n"


def split_pem_blocks(text: str, *, label: str = "certificate") -> list[str]:
    """Split a PEM bundle into canonicalized single-certificate blocks."""
    if not isinstance(text, str) or not text.strip():
        raise PEMError(f"{label}: empty PEM input")
    matches = PEM_BLOCK_RE.findall(text)
    if not matches:
        raise PEMError(f"{label}: no 'BEGIN CERTIFICATE' PEM block found")
    return [normalize_pem_block(block) for block in matches]


def format_utc(dt: datetime) -> str:
    """Format a timezone-aware datetime as ``YYYY-MM-DDTHH:MM:SSZ``."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_activation_time(value: str | int | float) -> datetime:
    """Parse the activation instant.

    Accepted forms:
    - ISO-8601 string (``2026-12-02T00:00:00Z``, with offset, or naive -> UTC);
    - Unix epoch seconds as a number (int/float) or numeric string.
    """
    if isinstance(value, bool):
        raise RequestInputError("activation_time must be an ISO-8601 string or epoch seconds")
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise RequestInputError("activation_time must not be empty")
        iso_text = text[:-1] + "+00:00" if text.endswith("Z") else text
        try:
            parsed = datetime.fromisoformat(iso_text)
        except ValueError:
            try:
                return datetime.fromtimestamp(float(text), tz=timezone.utc)
            except ValueError as exc:
                raise RequestInputError(
                    "activation_time must be an ISO-8601 timestamp (e.g. "
                    "'2026-12-02T00:00:00Z') or Unix epoch seconds"
                ) from exc
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    raise RequestInputError("activation_time must be an ISO-8601 string or epoch seconds")


def normalize_domain(domain: str) -> str:
    if not isinstance(domain, str):
        raise RequestInputError("domain must be a string")
    d = domain.strip().lower()
    if d.endswith("."):
        d = d[:-1]
    if not d or len(d) > MAX_DOMAIN_LEN or any(ch.isspace() for ch in d):
        raise RequestInputError(f"invalid domain: {domain!r}")
    allowed = set("abcdefghijklmnopqrstuvwxyz0123456789.-_")
    if any(ch not in allowed for ch in d):
        raise RequestInputError(
            f"domain {domain!r} contains unsupported characters; expected a DNS name"
        )
    return d


@dataclass(frozen=True)
class CertInfo:
    """One parsed X.509 certificate, kept as its exact canonical PEM block."""

    pem: str
    der: bytes
    sha256: str
    cert: x509.Certificate
    subject_der: bytes
    issuer_der: bytes
    subject_dn: str
    issuer_dn: str
    common_name: str
    serial_hex: str
    not_before: datetime
    not_after: datetime
    is_self_signed: bool

    @property
    def der_bytes(self) -> int:
        return len(self.der)

    def to_dto(self, *, role: str, position: int | None = None,
               candidate_index: int | None = None) -> dict:
        return {
            "role": role,
            "position": position,
            "candidate_index": candidate_index,
            "subject": self.subject_dn,
            "issuer": self.issuer_dn,
            "common_name": self.common_name,
            "serial_number": self.serial_hex,
            "not_before": format_utc(self.not_before),
            "not_after": format_utc(self.not_after),
            "der_bytes": self.der_bytes,
            "sha256": self.sha256,
        }


def parse_certificate(pem_block: str, *, label: str) -> CertInfo:
    try:
        cert = x509.load_pem_x509_certificate(pem_block.encode("ascii"))
    except Exception as exc:  # cryptography raises various errors
        raise PEMError(f"{label}: failed to parse X.509 certificate: {exc}") from exc

    der = cert.public_bytes(serialization.Encoding.DER)
    sha = hashlib.sha256(der).hexdigest()
    subject_der = cert.subject.public_bytes(serialization.Encoding.DER)
    issuer_der = cert.issuer.public_bytes(serialization.Encoding.DER)

    cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    common_name = cn_attrs[0].value if cn_attrs else ""

    self_signed = False
    if subject_der == issuer_der:
        try:
            cert.verify_directly_issued_by(cert)
            self_signed = True
        except (InvalidSignature, Exception):  # noqa: BLE001 - any failure => not self-issued
            self_signed = False

    return CertInfo(
        pem=pem_block,
        der=der,
        sha256=sha,
        cert=cert,
        subject_der=subject_der,
        issuer_der=issuer_der,
        subject_dn=cert.subject.rfc4514_string(),
        issuer_dn=cert.issuer.rfc4514_string(),
        common_name=common_name,
        serial_hex=format(cert.serial_number, "x"),
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        is_self_signed=self_signed,
    )


def parse_pem_bundle(text: str, *, label: str) -> list[CertInfo]:
    """Parse a PEM string that may contain one or more certificate blocks."""
    blocks = split_pem_blocks(text, label=label)
    return [parse_certificate(block, label=f"{label} block#{i + 1}")
            for i, block in enumerate(blocks)]


class LinkGraph:
    """Cached directed issuance edges ``child -> parent``.

    An edge exists when the parent's subject name equals the child's issuer
    name (DER Name equality) and the parent's public key verifies the child's
    signature.  Nodes are full certificates; two cross-signed certs with the
    same subject/key are different nodes because their DER/SHA-256 differ.
    """

    def __init__(self) -> None:
        self._cache: dict[tuple[str, str], bool] = {}

    def issues(self, child: CertInfo, parent: CertInfo) -> bool:
        key = (child.sha256, parent.sha256)
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        result = self._compute(child, parent)
        self._cache[key] = result
        return result

    @staticmethod
    def _compute(child: CertInfo, parent: CertInfo) -> bool:
        # Name linkage first (cheap and precise).
        if child.issuer_der != parent.subject_der:
            return False
        try:
            child.cert.verify_directly_issued_by(parent.cert)
        except InvalidSignature:
            return False
        except Exception:
            # Unsupported key/algorithm or malformed signature => no edge.
            return False
        return True


def render_chain(leaf: CertInfo, selected: Iterable[CertInfo]) -> str:
    """Render the deployed ordered PEM chain: leaf first, then intermediates."""
    parts = [leaf.pem]
    parts.extend(c.pem for c in selected)
    return "".join(parts)


def chain_der_size(leaf: CertInfo, selected: Iterable[CertInfo]) -> int:
    return leaf.der_bytes + sum(c.der_bytes for c in selected)

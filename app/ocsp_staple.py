"""Offline OCSP staple intake, verification and persistent storage.

Two concerns live here:

1. :func:`verify_submission` — pure cryptographic/semantic verification of one
   operator submission (leaf PEM + issuing-CA PEM + single-certificate OCSP
   response DER).  It checks, in order:

   - the leaf is directly issued by the supplied CA (issuer-name equality plus
     the CA public key verifying the leaf signature);
   - the OCSP response is ``successful`` and contains exactly ONE SingleResponse
     (a single-certificate response);
   - the CertID matches the leaf/CA pair: serial number, ``issuerNameHash``
     (hash of the CA subject DER) and ``issuerKeyHash`` (hash of the CA
     subjectPublicKey bit string), all under the response's CertID hash
     algorithm;
   - the response signature verifies with the *direct issuing CA's* public key
     (delegated responder certificates are not accepted — the operator supplies
     exactly the CA that must have signed the response);
   - the response is currently valid: ``thisUpdate <= now`` and
     ``now < nextUpdate``.  ``nextUpdate`` is mandatory: the gateway must stop
     serving a staple once it expires, so a response without an expiry cannot
     be accepted.

   Any failure raises :class:`OcspError` and leaves stored state untouched.

2. :class:`OcspStapleStore` — thread-safe, restart-persistent record keeper.
   Verification runs WITHOUT the store lock so retrievals proceed while
   submissions are being verified; only the tiny compare-and-swap commit is
   serialized.  Per leaf (keyed by the SHA-256 of the leaf DER) the record with
   the newest ``thisUpdate`` wins:

   - newer ``thisUpdate``            -> atomically replace (file first, then memory);
   - equal ``thisUpdate``            -> only a byte-identical retransmission is
                                        accepted (idempotent no-op); anything
                                        else is a 409 conflict;
   - older ``thisUpdate``            -> 409 stale; the newer record is kept even
                                        though the old response verified fine.

   A failed verification or a failed write never disturbs the existing record.
   Records survive restarts via one JSON file per leaf under the store
   directory (atomic ``os.replace``), including the expiry (``nextUpdate``).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
import os
import re
import tempfile
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, padding, rsa
from cryptography.x509 import ocsp as x509_ocsp
from cryptography.x509.oid import SignatureAlgorithmOID

from .certstore import CertInfo, PEMError, format_utc, parse_certificate, split_pem_blocks

logger = logging.getLogger("ocsp_staple")

#: Hard cap on one OCSP response DER (single-certificate responses are ~0.5-2 KB).
MAX_OCSP_DER_BYTES = 100_000

#: On-disk record schema version.
STORE_VERSION = 1

_FINGERPRINT_RE = re.compile(r"[0-9a-fA-F]{64}")


class OcspError(Exception):
    """API-facing error (mapped to the standard ``{"error": ...}`` envelope)."""

    def __init__(self, status_code: int, code: str, message: str,
                 details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.details = details or {}


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _epoch(dt: datetime) -> int:
    return int(dt.timestamp())


def normalize_fingerprint(value: str) -> str:
    """Validate and lowercase a leaf SHA-256 fingerprint path parameter."""
    text = (value or "").strip()
    if not _FINGERPRINT_RE.fullmatch(text):
        raise OcspError(
            400,
            "INVALID_FINGERPRINT",
            "leaf fingerprint must be 64 hexadecimal characters "
            "(SHA-256 of the leaf certificate DER)",
            {"fingerprint": value},
        )
    return text.lower()


def decode_der_b64(text: str) -> bytes:
    """Decode the base64 OCSP response body (whitespace tolerated)."""
    compact = "".join(text.split())
    if not compact:
        raise OcspError(400, "INVALID_REQUEST", "ocsp_response_der must not be empty")
    try:
        der = base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise OcspError(
            400,
            "INVALID_REQUEST",
            f"ocsp_response_der is not valid base64: {exc}",
        ) from exc
    if not der:
        raise OcspError(400, "INVALID_REQUEST", "ocsp_response_der decoded to zero bytes")
    if len(der) > MAX_OCSP_DER_BYTES:
        raise OcspError(
            400,
            "INVALID_REQUEST",
            f"OCSP response DER is {len(der)} bytes, above the "
            f"{MAX_OCSP_DER_BYTES}-byte limit for a single-certificate response",
        )
    return der


def _subject_public_key_bits(cert: CertInfo) -> bytes:
    """Extract the subjectPublicKey bit-string contents (what issuerKeyHash covers)."""

    def read_tlv(buf: bytes, off: int) -> tuple[int, bytes, int]:
        if off >= len(buf):
            raise ValueError("truncated DER")
        tag = buf[off]
        off += 1
        if off >= len(buf):
            raise ValueError("truncated DER length")
        length = buf[off]
        off += 1
        if length & 0x80:
            nbytes = length & 0x7F
            if nbytes == 0 or nbytes > 4 or off + nbytes > len(buf):
                raise ValueError("unsupported DER length")
            length = int.from_bytes(buf[off:off + nbytes], "big")
            off += nbytes
        if off + length > len(buf):
            raise ValueError("truncated DER value")
        return tag, buf[off:off + length], off + length

    spki = cert.cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    try:
        tag, seq, _ = read_tlv(spki, 0)
        if tag != 0x30:
            raise ValueError("SubjectPublicKeyInfo is not a SEQUENCE")
        tag, _alg, off = read_tlv(seq, 0)
        if tag != 0x30:
            raise ValueError("algorithm identifier is not a SEQUENCE")
        tag, bitstr, _ = read_tlv(seq, off)
        if tag != 0x03:
            raise ValueError("subjectPublicKey is not a BIT STRING")
        if not bitstr or bitstr[0] != 0:
            raise ValueError("subjectPublicKey has unexpected unused-bits count")
        return bitstr[1:]
    except ValueError as exc:  # pragma: no cover - real certificates never hit this
        raise OcspError(
            500,
            "INTERNAL_ERROR",
            f"could not decode issuer SubjectPublicKeyInfo: {exc}",
        ) from exc


def _hash_bytes(algorithm: hashes.HashAlgorithm, data: bytes) -> bytes:
    digest = hashes.Hash(algorithm)
    digest.update(data)
    return digest.finalize()


def _oid_name(oid) -> str:
    """Friendly algorithm name with a dotted-string fallback."""
    return getattr(oid, "_name", None) or oid.dotted_string


@dataclass(frozen=True)
class VerifiedStaple:
    """A fully verified submission, ready to compete for storage."""

    leaf: CertInfo
    issuer: CertInfo
    der: bytes
    der_sha256: str
    certificate_status: str  # "good" | "revoked" | "unknown"
    this_update: datetime
    next_update: datetime
    produced_at: datetime | None
    serial_hex: str
    responder_id: str | None
    certid_hash_name: str
    signature_algorithm: str
    revocation_time: datetime | None
    revocation_reason: str | None
    embedded_certificates: int
    checks: dict[str, Any]


def _parse_single_cert(pem_text: str, *, label: str) -> CertInfo:
    try:
        blocks = split_pem_blocks(pem_text, label=label)
        if len(blocks) != 1:
            raise PEMError(
                f"{label} must contain exactly one PEM certificate "
                f"(found {len(blocks)})"
            )
        return parse_certificate(blocks[0], label=label)
    except PEMError as exc:
        raise OcspError(400, "INVALID_PEM", str(exc)) from exc


def verify_submission(
    leaf_pem: str,
    issuer_pem: str,
    der: bytes,
    *,
    now: datetime | None = None,
) -> VerifiedStaple:
    """Verify one operator submission; raise :class:`OcspError` on any failure."""
    now = now or utc_now()

    # ---- 1. leaf issuance relationship with the supplied direct CA ----
    leaf = _parse_single_cert(leaf_pem, label="leaf_certificate")
    issuer = _parse_single_cert(issuer_pem, label="issuer_certificate")
    if leaf.issuer_der != issuer.subject_der:
        raise OcspError(
            400,
            "ISSUANCE_MISMATCH",
            "leaf_certificate issuer does not match issuer_certificate subject: "
            "the supplied CA is not the leaf's direct issuer",
            {"leaf_issuer": leaf.issuer_dn, "ca_subject": issuer.subject_dn},
        )
    try:
        leaf.cert.verify_directly_issued_by(issuer.cert)
    except InvalidSignature as exc:
        raise OcspError(
            400,
            "ISSUANCE_MISMATCH",
            "the supplied CA's public key does not verify the leaf certificate "
            "signature (issuer name matches but the key does not)",
            {"leaf_issuer": leaf.issuer_dn, "ca_subject": issuer.subject_dn},
        ) from exc
    except Exception as exc:  # unsupported algorithm etc.
        raise OcspError(
            400,
            "ISSUANCE_MISMATCH",
            f"could not verify the leaf signature with the supplied CA key: {exc}",
        ) from exc

    # ---- 2. OCSP response envelope: successful + exactly one SingleResponse ----
    try:
        resp = x509_ocsp.load_der_ocsp_response(der)
    except Exception as exc:
        raise OcspError(
            400,
            "INVALID_OCSP_DER",
            f"ocsp_response_der is not a parseable DER OCSP response: {exc}",
        ) from exc

    if resp.response_status != x509_ocsp.OCSPResponseStatus.SUCCESSFUL:
        raise OcspError(
            400,
            "OCSP_RESPONSE_STATUS",
            f"OCSP response status is {resp.response_status.name.lower()}, "
            "not successful; no staple was stored",
            {"response_status": resp.response_status.name.lower()},
        )

    single_count = len(list(resp.responses))
    if single_count != 1:
        raise OcspError(
            400,
            "OCSP_MULTI_RESPONSE",
            f"OCSP response contains {single_count} SingleResponse entries; "
            "exactly one (a single-certificate response) is required",
            {"single_response_count": single_count},
        )

    # ---- 3. CertID must name this exact leaf issued by this exact CA ----
    certid_hash = resp.hash_algorithm
    issuer_key_bits = _subject_public_key_bits(issuer)
    try:
        want_name_hash = _hash_bytes(certid_hash, issuer.subject_der)
        want_key_hash = _hash_bytes(certid_hash, issuer_key_bits)
    except Exception as exc:
        raise OcspError(
            400,
            "OCSP_UNSUPPORTED_HASH",
            f"unsupported CertID hash algorithm "
            f"{getattr(certid_hash, 'name', certid_hash)!r}: {exc}",
        ) from exc

    certid_failures: list[str] = []
    if resp.serial_number != leaf.cert.serial_number:
        certid_failures.append(
            f"serial number {resp.serial_number:#x} != leaf serial "
            f"{leaf.cert.serial_number:#x}"
        )
    if resp.issuer_name_hash != want_name_hash:
        certid_failures.append("issuerNameHash does not match the CA subject")
    if resp.issuer_key_hash != want_key_hash:
        certid_failures.append("issuerKeyHash does not match the CA public key")
    if certid_failures:
        raise OcspError(
            400,
            "CERTID_MISMATCH",
            "OCSP CertID does not identify the submitted leaf/CA pair: "
            + "; ".join(certid_failures),
            {
                "failures": certid_failures,
                "leaf_serial_number": leaf.serial_hex,
                "response_serial_number": format(resp.serial_number, "x"),
                "certid_hash_algorithm": certid_hash.name,
            },
        )

    # ---- 4. response signature must verify with the direct CA's key ----
    sig_oid = resp.signature_algorithm_oid
    sig_hash = resp.signature_hash_algorithm
    public_key = issuer.cert.public_key()
    try:
        if isinstance(public_key, rsa.RSAPublicKey):
            if sig_oid == SignatureAlgorithmOID.RSASSA_PSS:
                raise OcspError(
                    400,
                    "OCSP_UNSUPPORTED_SIGALG",
                    "RSASSA-PSS OCSP response signatures are not supported; "
                    "use RSA PKCS#1 v1.5, ECDSA or Ed25519/Ed448",
                    {"signature_algorithm_oid": sig_oid.dotted_string},
                )
            if sig_hash is None:
                raise OcspError(
                    400,
                    "OCSP_UNSUPPORTED_SIGALG",
                    "OCSP response signature carries no hash algorithm",
                    {"signature_algorithm_oid": sig_oid.dotted_string},
                )
            public_key.verify(resp.signature, resp.tbs_response_bytes,
                              padding.PKCS1v15(), sig_hash)
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            if sig_hash is None:
                raise OcspError(
                    400,
                    "OCSP_UNSUPPORTED_SIGALG",
                    "OCSP response signature carries no hash algorithm",
                    {"signature_algorithm_oid": sig_oid.dotted_string},
                )
            public_key.verify(resp.signature, resp.tbs_response_bytes,
                              ec.ECDSA(sig_hash))
        elif isinstance(public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            public_key.verify(resp.signature, resp.tbs_response_bytes)
        else:
            raise OcspError(
                400,
                "OCSP_UNSUPPORTED_SIGALG",
                f"unsupported issuer public key type {type(public_key).__name__}",
            )
    except InvalidSignature as exc:
        raise OcspError(
            400,
            "OCSP_SIGNATURE_INVALID",
            "OCSP response signature does not verify with the supplied "
            "direct-CA public key",
            {"signature_algorithm_oid": sig_oid.dotted_string},
        ) from exc

    # ---- 5. validity window: thisUpdate reached, nextUpdate still ahead ----
    this_update = resp.this_update_utc
    next_update = resp.next_update_utc
    if this_update > now:
        raise OcspError(
            400,
            "OCSP_NOT_YET_VALID",
            f"OCSP thisUpdate {format_utc(this_update)} is in the future "
            f"(now {format_utc(now)}); the response is not accepted yet",
            {"this_update": format_utc(this_update), "now": format_utc(now)},
        )
    if next_update is None:
        raise OcspError(
            400,
            "OCSP_NO_NEXT_UPDATE",
            "OCSP response has no nextUpdate; the gateway must be able to stop "
            "stapling at a deterministic expiry, so such responses are refused",
        )
    if now >= next_update:
        raise OcspError(
            400,
            "OCSP_EXPIRED",
            f"OCSP nextUpdate {format_utc(next_update)} has already passed "
            f"(now {format_utc(now)}); the response is expired",
            {"next_update": format_utc(next_update), "now": format_utc(now)},
        )

    status_map = {
        x509_ocsp.OCSPCertStatus.GOOD: "good",
        x509_ocsp.OCSPCertStatus.REVOKED: "revoked",
        x509_ocsp.OCSPCertStatus.UNKNOWN: "unknown",
    }
    certificate_status = status_map[resp.certificate_status]

    if resp.responder_name is not None:
        responder_id = f"byName:{resp.responder_name.rfc4514_string()}"
    elif resp.responder_key_hash is not None:
        responder_id = f"byKey:{resp.responder_key_hash.hex()}"
    else:  # pragma: no cover - responder_id is mandatory in BasicOCSPResponse
        responder_id = None

    revocation_reason = (
        resp.revocation_reason.name if resp.revocation_reason is not None else None
    )

    checks = {
        "response_status": "successful",
        "single_response_count": single_count,
        "leaf_issued_by_ca": True,
        "certid_matches": True,
        "ca_signature_valid": True,
        "this_update_reached": True,
        "next_update_in_future": True,
        "certid_hash_algorithm": certid_hash.name,
        "signature_algorithm": _oid_name(sig_oid),
        "embedded_certificates": len(resp.certificates),
        "verified_at": format_utc(now),
    }

    return VerifiedStaple(
        leaf=leaf,
        issuer=issuer,
        der=der,
        der_sha256=hashlib.sha256(der).hexdigest(),
        certificate_status=certificate_status,
        this_update=this_update,
        next_update=next_update,
        produced_at=resp.produced_at_utc,
        serial_hex=format(resp.serial_number, "x"),
        responder_id=responder_id,
        certid_hash_name=certid_hash.name,
        signature_algorithm=_oid_name(sig_oid),
        revocation_time=resp.revocation_time_utc,
        revocation_reason=revocation_reason,
        embedded_certificates=len(resp.certificates),
        checks=checks,
    )


@dataclass
class StapleRecord:
    """The stored latest OCSP staple for one leaf certificate."""

    leaf_sha256: str
    leaf_pem: str
    issuer_pem: str
    der: bytes
    der_sha256: str
    certificate_status: str
    this_update: datetime
    next_update: datetime
    produced_at: datetime | None
    serial_hex: str
    leaf_subject: str
    leaf_issuer: str
    issuer_subject: str
    responder_id: str | None
    revocation_time: datetime | None
    revocation_reason: str | None
    stored_at: datetime

    # ---------- DTOs ----------
    def to_dto(self) -> dict[str, Any]:
        return {
            "leaf_sha256": self.leaf_sha256,
            "leaf_subject": self.leaf_subject,
            "leaf_issuer": self.leaf_issuer,
            "leaf_serial_number": self.serial_hex,
            "issuer_subject": self.issuer_subject,
            "certificate_status": self.certificate_status,
            "this_update": format_utc(self.this_update),
            "this_update_epoch": _epoch(self.this_update),
            "next_update": format_utc(self.next_update),
            "next_update_epoch": _epoch(self.next_update),
            "produced_at": format_utc(self.produced_at) if self.produced_at else None,
            "responder_id": self.responder_id,
            "revocation_time": format_utc(self.revocation_time) if self.revocation_time else None,
            "revocation_reason": self.revocation_reason,
            "ocsp_der_sha256": self.der_sha256,
            "ocsp_der_bytes": len(self.der),
            "stored_at": format_utc(self.stored_at),
        }

    # ---------- persistence ----------
    def to_json_dict(self) -> dict[str, Any]:
        return {
            "version": STORE_VERSION,
            "leaf_sha256": self.leaf_sha256,
            "leaf_pem": self.leaf_pem,
            "issuer_pem": self.issuer_pem,
            "ocsp_der_b64": base64.b64encode(self.der).decode("ascii"),
            "ocsp_der_sha256": self.der_sha256,
            "certificate_status": self.certificate_status,
            "this_update_epoch": _epoch(self.this_update),
            "next_update_epoch": _epoch(self.next_update),
            "produced_at_epoch": _epoch(self.produced_at) if self.produced_at else None,
            "serial_number": self.serial_hex,
            "leaf_subject": self.leaf_subject,
            "leaf_issuer": self.leaf_issuer,
            "issuer_subject": self.issuer_subject,
            "responder_id": self.responder_id,
            "revocation_time_epoch": _epoch(self.revocation_time) if self.revocation_time else None,
            "revocation_reason": self.revocation_reason,
            "stored_at_epoch": _epoch(self.stored_at),
        }

    @classmethod
    def from_json_dict(cls, data: dict[str, Any]) -> "StapleRecord":
        def dt(epoch_value: Any, *, field: str) -> datetime:
            if not isinstance(epoch_value, (int, float)):
                raise ValueError(f"record field {field!r} is missing or not a number")
            return datetime.fromtimestamp(epoch_value, tz=timezone.utc)

        def dt_opt(epoch_value: Any) -> datetime | None:
            if epoch_value is None:
                return None
            return datetime.fromtimestamp(float(epoch_value), tz=timezone.utc)

        der = base64.b64decode(data["ocsp_der_b64"], validate=True)
        record = cls(
            leaf_sha256=str(data["leaf_sha256"]),
            leaf_pem=str(data["leaf_pem"]),
            issuer_pem=str(data["issuer_pem"]),
            der=der,
            der_sha256=str(data["ocsp_der_sha256"]),
            certificate_status=str(data["certificate_status"]),
            this_update=dt(data.get("this_update_epoch"), field="this_update_epoch"),
            next_update=dt(data.get("next_update_epoch"), field="next_update_epoch"),
            produced_at=dt_opt(data.get("produced_at_epoch")),
            serial_hex=str(data["serial_number"]),
            leaf_subject=str(data["leaf_subject"]),
            leaf_issuer=str(data["leaf_issuer"]),
            issuer_subject=str(data["issuer_subject"]),
            responder_id=data.get("responder_id"),
            revocation_time=dt_opt(data.get("revocation_time_epoch")),
            revocation_reason=data.get("revocation_reason"),
            stored_at=dt(data.get("stored_at_epoch"), field="stored_at_epoch"),
        )
        if hashlib.sha256(der).hexdigest() != record.der_sha256:
            raise ValueError("record DER does not match its stored SHA-256")
        return record


class OcspStapleStore:
    """Thread-safe latest-staple store with JSON-file persistence.

    The lock is only ever held for dict lookups and the atomic file replace —
    never during cryptographic verification — so retrievals proceed while
    submissions are being verified.
    """

    def __init__(self, store_dir: str | os.PathLike[str],
                 clock: Callable[[], datetime] = utc_now) -> None:
        self._dir = Path(store_dir)
        self._clock = clock
        self._lock = threading.RLock()
        self._records: dict[str, StapleRecord] = {}
        self._dir.mkdir(parents=True, exist_ok=True)
        self._load()

    # ---------------- persistence ----------------
    def _load(self) -> None:
        loaded, skipped = 0, 0
        for path in sorted(self._dir.glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                record = StapleRecord.from_json_dict(data)
                if record.leaf_sha256 != path.stem:
                    raise ValueError("record leaf_sha256 does not match its file name")
                self._records[record.leaf_sha256] = record
                loaded += 1
            except Exception as exc:  # keep the file for forensics, skip it
                skipped += 1
                logger.warning("skipping unreadable staple record %s: %s", path, exc)
        logger.info(
            "OCSP staple store restored from %s: %d record(s)%s",
            self._dir, loaded, f", {skipped} skipped" if skipped else "",
        )

    def _persist(self, record: StapleRecord) -> None:
        """Atomically write the record file; raise OcspError on failure."""
        target = self._dir / f"{record.leaf_sha256}.json"
        tmp_path: str | None = None
        try:
            with tempfile.NamedTemporaryFile(
                "w", dir=str(self._dir), prefix=".tmp-", suffix=".json",
                delete=False, encoding="utf-8",
            ) as tmp:
                tmp_path = tmp.name
                json.dump(record.to_json_dict(), tmp, indent=2)
                tmp.write("\n")
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp_path, target)
        except OSError as exc:
            if tmp_path is not None:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            raise OcspError(
                500,
                "STORE_WRITE_FAILED",
                f"failed to persist the staple record; the previous record "
                f"(if any) is unchanged: {exc}",
            ) from exc

    # ---------------- submissions ----------------
    def submit(self, leaf_pem: str, issuer_pem: str, der: bytes
               ) -> tuple[VerifiedStaple, str, StapleRecord, bool]:
        """Verify and maybe store one submission.

        Returns ``(verified, outcome, record, stored)`` where ``outcome`` is
        ``stored_new`` | ``replaced_with_newer`` | ``duplicate_identical``.
        Raises :class:`OcspError` on verification failure, staleness, conflict
        or write failure — in every case the previous record is preserved.
        """
        # Cryptographic verification happens WITHOUT the store lock: retrievals
        # and other submissions proceed while this runs.
        verified = verify_submission(leaf_pem, issuer_pem, der, now=self._clock())
        fingerprint = verified.leaf.sha256

        with self._lock:
            current = self._records.get(fingerprint)
            if current is not None:
                if verified.this_update < current.this_update:
                    raise OcspError(
                        409,
                        "STALE_THIS_UPDATE",
                        "the stored record already has a newer thisUpdate "
                        f"({format_utc(current.this_update)}); the older response "
                        f"(thisUpdate {format_utc(verified.this_update)}) verified "
                        "but must not overwrite it",
                        {
                            "stored_this_update": format_utc(current.this_update),
                            "submitted_this_update": format_utc(verified.this_update),
                            "record": current.to_dto(),
                        },
                    )
                if verified.this_update == current.this_update:
                    if verified.der_sha256 == current.der_sha256:
                        # Idempotent exact retransmission: accepted, no rewrite.
                        return verified, "duplicate_identical", current, False
                    raise OcspError(
                        409,
                        "THIS_UPDATE_CONFLICT",
                        "a different OCSP response with the same thisUpdate "
                        f"({format_utc(current.this_update)}) is already stored; "
                        "only byte-identical retransmission is accepted",
                        {
                            "this_update": format_utc(current.this_update),
                            "stored_ocsp_der_sha256": current.der_sha256,
                            "submitted_ocsp_der_sha256": verified.der_sha256,
                            "record": current.to_dto(),
                        },
                    )

            record = StapleRecord(
                leaf_sha256=fingerprint,
                leaf_pem=verified.leaf.pem,
                issuer_pem=verified.issuer.pem,
                der=verified.der,
                der_sha256=verified.der_sha256,
                certificate_status=verified.certificate_status,
                this_update=verified.this_update,
                next_update=verified.next_update,
                produced_at=verified.produced_at,
                serial_hex=verified.serial_hex,
                leaf_subject=verified.leaf.subject_dn,
                leaf_issuer=verified.leaf.issuer_dn,
                issuer_subject=verified.issuer.subject_dn,
                responder_id=verified.responder_id,
                revocation_time=verified.revocation_time,
                revocation_reason=verified.revocation_reason,
                stored_at=self._clock(),
            )
            # Persist first; only on success swap the in-memory record, so a
            # write failure keeps the previous record intact.
            self._persist(record)
            self._records[fingerprint] = record
            outcome = "stored_new" if current is None else "replaced_with_newer"
            return verified, outcome, record, True

    # ---------------- retrieval ----------------
    def get_record(self, fingerprint: str) -> StapleRecord | None:
        with self._lock:
            return self._records.get(fingerprint)

    def servable_record(self, fingerprint: str) -> StapleRecord:
        """Return the latest record if the gateway may staple it right now.

        Only a record whose status is ``good`` and whose ``nextUpdate`` is
        still in the future is servable; a newer revoked/unknown record stops
        issuance the moment it is stored, and expiry stops it at nextUpdate.
        """
        with self._lock:
            record = self._records.get(fingerprint)
        if record is None:
            raise OcspError(
                404,
                "STAPLE_NOT_FOUND",
                "no OCSP staple is stored for this leaf fingerprint",
                {"leaf_sha256": fingerprint},
            )
        now = self._clock()
        if record.certificate_status == "revoked":
            raise OcspError(
                409,
                "STAPLE_REVOKED",
                "the latest stored OCSP response for this leaf reports "
                "revoked; stapling is stopped",
                {"record": record.to_dto()},
            )
        if record.certificate_status == "unknown":
            raise OcspError(
                409,
                "STAPLE_UNKNOWN",
                "the latest stored OCSP response for this leaf reports "
                "unknown; stapling is stopped",
                {"record": record.to_dto()},
            )
        if now >= record.next_update:
            raise OcspError(
                409,
                "STAPLE_EXPIRED",
                f"the latest stored OCSP response expired at nextUpdate "
                f"{format_utc(record.next_update)}; stapling is stopped",
                {"record": record.to_dto(), "now": format_utc(now)},
            )
        return record

    def __len__(self) -> int:
        with self._lock:
            return len(self._records)

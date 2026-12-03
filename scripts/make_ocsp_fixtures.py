#!/usr/bin/env python3
"""Generate a dedicated PKI and OCSP response fixtures for the stapling API.

Everything is produced offline with the ``cryptography`` package (a pinned
project dependency); no network and no OpenSSL CLI are needed.  The script is
both a CLI (writes fixtures + ready-to-paste /docs payloads into a directory)
and an importable helper used by ``scripts/ocsp_selftest.py`` to mint fresh,
time-sensitive responses on the fly.

Layout written to the output directory:

  ca.pem / ca.key            direct issuing CA ("GSB OCSP Test Issuing CA")
  leaf.pem / leaf.key        gateway leaf (CN/SAN=gsb-example.test, serverAuth)
  leaf2.pem / leaf2.key      second leaf of the same CA (multi-response tests)
  other-ca.pem/key           unrelated CA (issuance-mismatch negative tests)
  ocsp_good.der              good, thisUpdate=-2min,  nextUpdate=+1h
  ocsp_revoked.der           revoked (keyCompromise), thisUpdate=-1min
  ocsp_unknown.der           unknown, thisUpdate=-30s
  ocsp_expired.der           good but nextUpdate already passed
  ocsp_not_yet_valid.der     thisUpdate in the future
  ocsp_no_next_update.der    good without nextUpdate
  ocsp_bad_sig.der           signed by an unrelated key
  ocsp_wrong_serial.der      CertID serial = leaf serial + 1
  ocsp_short.der             good, nextUpdate a few seconds ahead (live expiry)
  payload_*.json             {"leaf_certificate","issuer_certificate",
                              "ocsp_response_der"} bodies ready for /docs
  MANIFEST.txt

Usage: python3 scripts/make_ocsp_fixtures.py [OUTPUT_DIR]
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import NameOID

DOMAIN = "gsb-example.test"
SHORT_TTL_SECONDS = 8


def _name(cn: str) -> x509.Name:
    return x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "GSB SelfTest"),
    ])


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def make_ca(cn: str, serial: int) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = _now()
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(_name(cn))
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert, key


def make_leaf(cn: str, san: str, serial: int,
              issuer: x509.Certificate, issuer_key: rsa.RSAPrivateKey,
              ) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = _now()
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(issuer.subject)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + dt.timedelta(days=397))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=True, data_encipherment=False,
                key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
        .sign(issuer_key, hashes.SHA256())
    )
    return cert, key


def build_ocsp_der(
    *,
    cert: x509.Certificate,
    issuer: x509.Certificate,
    signing_key,
    responder_cert: x509.Certificate | None = None,
    status: ocsp.OCSPCertStatus = ocsp.OCSPCertStatus.GOOD,
    this_update: dt.datetime,
    next_update: dt.datetime | None,
    revocation_time: dt.datetime | None = None,
    revocation_reason: x509.ReasonFlags | None = None,
    certid_hash=hashes.SHA1(),
    signature_hash=hashes.SHA256(),
) -> bytes:
    """Mint a signed single-certificate OCSP response (DER).

    ``issuer`` feeds the CertID issuer hashes; ``responder_cert`` (default:
    the issuer) is the responder_id whose key signs — passing a different
    responder cert + key yields a response whose CertID matches but whose
    signature does NOT verify against the submitted CA (bad-signature tests).
    """
    responder_cert = responder_cert or issuer
    builder = ocsp.OCSPResponseBuilder()
    builder = builder.add_response(
        cert=cert,
        issuer=issuer,
        algorithm=certid_hash,
        cert_status=status,
        this_update=this_update,
        next_update=next_update,
        revocation_time=revocation_time,
        revocation_reason=revocation_reason,
    )
    builder = builder.responder_id(ocsp.OCSPResponderEncoding.HASH, responder_cert)
    return builder.sign(signing_key, signature_hash).public_bytes(serialization.Encoding.DER)


def pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def payload_json(leaf_pem: str, ca_pem: str, der: bytes) -> str:
    return json.dumps(
        {
            "leaf_certificate": leaf_pem,
            "issuer_certificate": ca_pem,
            "ocsp_response_der": base64.b64encode(der).decode("ascii"),
        },
        indent=2,
    ) + "\n"


def generate(outdir: Path) -> dict[str, Path]:
    """Generate the full fixture set; returns a name -> path map."""
    outdir.mkdir(parents=True, exist_ok=True)
    now = _now()
    written: dict[str, Path] = {}

    def write(name: str, data: str | bytes) -> None:
        path = outdir / name
        if isinstance(data, str):
            path.write_text(data, encoding="utf-8")
        else:
            path.write_bytes(data)
        written[name] = path

    ca, ca_key = make_ca("GSB OCSP Test Issuing CA", serial=7001)
    other_ca, other_key = make_ca("GSB OCSP Unrelated CA", serial=9001)
    leaf, leaf_key = make_leaf(DOMAIN, DOMAIN, 7101, ca, ca_key)
    leaf2, leaf2_key = make_leaf("second.gsb-example.test", "second.gsb-example.test",
                                 7102, ca, ca_key)
    # Ghost certificate: same CA, serial the leaf does NOT have -> its CertID
    # never matches the submitted leaf (CERTID_MISMATCH negative test).
    ghost, _ghost_key = make_leaf(DOMAIN, DOMAIN, 7199, ca, ca_key)

    write("ca.pem", pem(ca))
    write("ca.key", ca_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode("ascii"))
    write("other-ca.pem", pem(other_ca))
    write("leaf.pem", pem(leaf))
    write("leaf.key", leaf_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode("ascii"))
    write("leaf2.pem", pem(leaf2))
    write("leaf2.key", leaf2_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode("ascii"))

    leaf_pem, ca_pem = pem(leaf), pem(ca)

    def resp(name: str, **kwargs) -> bytes:
        kwargs.setdefault("signing_key", ca_key)
        der = build_ocsp_der(cert=leaf, issuer=ca, **kwargs)
        write(name, der)
        write("payload_" + name.replace("ocsp_", "").replace(".der", ".json"),
              payload_json(leaf_pem, ca_pem, der))
        return der

    resp("ocsp_good.der",
         this_update=now - dt.timedelta(minutes=2),
         next_update=now + dt.timedelta(hours=1))
    resp("ocsp_revoked.der",
         status=ocsp.OCSPCertStatus.REVOKED,
         this_update=now - dt.timedelta(minutes=1),
         next_update=now + dt.timedelta(hours=1),
         revocation_time=now - dt.timedelta(seconds=30),
         revocation_reason=x509.ReasonFlags.key_compromise)
    resp("ocsp_unknown.der",
         status=ocsp.OCSPCertStatus.UNKNOWN,
         this_update=now - dt.timedelta(seconds=30),
         next_update=now + dt.timedelta(hours=1))
    resp("ocsp_expired.der",
         this_update=now - dt.timedelta(hours=2),
         next_update=now - dt.timedelta(hours=1))
    resp("ocsp_not_yet_valid.der",
         this_update=now + dt.timedelta(hours=1),
         next_update=now + dt.timedelta(hours=2))
    resp("ocsp_no_next_update.der",
         this_update=now - dt.timedelta(minutes=2),
         next_update=None)
    resp("ocsp_bad_sig.der",
         signing_key=other_key,
         responder_cert=other_ca,
         this_update=now - dt.timedelta(minutes=2),
         next_update=now + dt.timedelta(hours=1))
    # CertID names the ghost certificate, not the submitted leaf.
    ghost_der = build_ocsp_der(
        cert=ghost, issuer=ca, signing_key=ca_key,
        this_update=now - dt.timedelta(minutes=2),
        next_update=now + dt.timedelta(hours=1),
    )
    write("ocsp_wrong_serial.der", ghost_der)
    write("payload_wrong_serial.json", payload_json(leaf_pem, ca_pem, ghost_der))
    resp("ocsp_short.der",
         this_update=now - dt.timedelta(seconds=10),
         next_update=now + dt.timedelta(seconds=SHORT_TTL_SECONDS))

    write("payload_wrong_issuer.json", payload_json(leaf_pem, pem(other_ca),
                                                    (outdir / "ocsp_good.der").read_bytes()))

    manifest = f"""Generated by scripts/make_ocsp_fixtures.py at {now:%Y-%m-%dT%H:%M:%SZ}

PKI:
  ca.pem        direct issuing CA (CN=GSB OCSP Test Issuing CA)
  leaf.pem      gateway leaf, CN/SAN={DOMAIN}, serial={leaf.serial_number:#x}
  leaf2.pem     second leaf of the same CA (multi-response tests)
  other-ca.pem  unrelated CA (issuance-mismatch negative test)

OCSP responses (all single-certificate, signed by ca.key unless noted):
  ocsp_good.der            good; thisUpdate=-2min, nextUpdate=+1h
  ocsp_revoked.der         revoked (keyCompromise); thisUpdate=-1min
  ocsp_unknown.der         unknown; thisUpdate=-30s
  ocsp_expired.der         good but nextUpdate already passed
  ocsp_not_yet_valid.der   thisUpdate +1h (not yet valid)
  ocsp_no_next_update.der  good without nextUpdate
  ocsp_bad_sig.der         signed by an unrelated key
  ocsp_wrong_serial.der    CertID serial = leaf serial + 1
  ocsp_short.der           good; nextUpdate only +{SHORT_TTL_SECONDS}s (live-expiry demo)

payload_*.json are complete POST /api/v1/ocsp/staples bodies (leaf PEM +
issuer CA PEM + base64 DER) ready to paste into /docs.
"""
    write("MANIFEST.txt", manifest)
    return written


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("outdir", nargs="?", default="test-work/ocsp",
                        help="output directory (default: test-work/ocsp)")
    args = parser.parse_args()
    written = generate(Path(args.outdir))
    print(f"wrote {len(written)} files to {args.outdir}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""End-to-end self-test for the OCSP stapling API.

Covers, against a real running HTTP service:

- submit/verify/store happy path (201 stored_new) and byte-identical GET;
- idempotent retransmission, same-thisUpdate conflict, stale-thisUpdate;
- the full verification negative matrix (issuance, CertID, CA signature,
  response status, multi-response, thisUpdate/nextUpdate window, base64/DER/
  PEM decoding) — after every failure the previously stored record is intact;
- revoked/unknown stop-issuance the moment they are stored, and recovery by a
  newer good response;
- live expiry: a stored good response stops being served once nextUpdate
  passes (到期停发);
- concurrency: a 24-thread submission storm with monotonically increasing
  thisUpdate values while GETs keep flowing (验签期间可照常取件) — the newest
  thisUpdate always wins; plus concurrent identical retransmits collapsing to
  exactly one stored record;
- restart persistence: records and their expiry times are restored from disk
  (self-hosted mode only).

Usage:
  python3 scripts/ocsp_selftest.py                     # manage its own server
  python3 scripts/ocsp_selftest.py --base-url URL      # test a running server
                                                       # (restart checks skip)
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.x509 import ocsp as x509_ocsp  # noqa: E402

import make_ocsp_fixtures as fx  # noqa: E402

CHECKS: list[tuple[str, bool, str]] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    CHECKS.append((name, bool(cond), detail))
    print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not cond else ""))


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------

def http_request(method: str, url: str, body: dict | None = None,
                 timeout: float = 30.0) -> tuple[int, dict, bytes, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        url, data=data, method=method,
        headers={"Content-Type": "application/json"} if data else {},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, _maybe_json(raw), raw, headers
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        headers = {k.lower(): v for k, v in exc.headers.items()}
        return exc.code, _maybe_json(raw), raw, headers


def _maybe_json(raw: bytes) -> dict:
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception:
        return {}


# ---------------------------------------------------------------------------
# Managed server (self-hosted mode)
# ---------------------------------------------------------------------------

class ManagedServer:
    def __init__(self, port: int, store_dir: Path, log_path: Path) -> None:
        self.port = port
        self.store_dir = store_dir
        self.log_path = log_path
        self.proc: subprocess.Popen | None = None

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> None:
        env = dict(os.environ)
        env["OCSP_STORE_DIR"] = str(self.store_dir)
        env["PYTHONUNBUFFERED"] = "1"
        logfh = open(self.log_path, "ab")
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:app",
             "--host", "127.0.0.1", "--port", str(self.port)],
            cwd=str(REPO_ROOT), env=env, stdout=logfh, stderr=subprocess.STDOUT,
        )
        deadline = time.time() + 40
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(
                    f"server exited early with {self.proc.returncode}; see {self.log_path}"
                )
            try:
                with urllib.request.urlopen(self.base_url + "/healthz", timeout=2) as resp:
                    if resp.status == 200:
                        return
            except Exception:
                time.sleep(0.3)
        raise RuntimeError(f"server did not become healthy; see {self.log_path}")

    def stop(self) -> None:
        if self.proc is None:
            return
        self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=10)
        self.proc = None

    def restart(self) -> None:
        self.stop()
        self.start()


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


# ---------------------------------------------------------------------------
# Fixture helpers
# ---------------------------------------------------------------------------

class ThisUpdateClock:
    """Strictly increasing thisUpdate values, always safely in the past."""

    def __init__(self) -> None:
        self._base = dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=900)
        self._tick = 0
        self._lock = threading.Lock()

    def next(self) -> dt.datetime:
        with self._lock:
            self._tick += 1
            return self._base + dt.timedelta(seconds=self._tick)


class OcspClient:
    def __init__(self, base_url: str, leaf_pem: str, ca_pem: str) -> None:
        self.base = base_url.rstrip("/")
        self.leaf_pem = leaf_pem
        self.ca_pem = ca_pem

    def submit_der(self, der: bytes, leaf_pem: str | None = None,
                   ca_pem: str | None = None) -> tuple[int, dict]:
        payload = {
            "leaf_certificate": leaf_pem if leaf_pem is not None else self.leaf_pem,
            "issuer_certificate": ca_pem if ca_pem is not None else self.ca_pem,
            "ocsp_response_der": base64.b64encode(der).decode("ascii"),
        }
        status, body, _raw, _h = http_request(
            "POST", self.base + "/api/v1/ocsp/staples", payload)
        return status, body

    def submit_payload(self, payload: dict) -> tuple[int, dict]:
        status, body, _raw, _h = http_request(
            "POST", self.base + "/api/v1/ocsp/staples", payload)
        return status, body

    def get(self, fingerprint: str) -> tuple[int, dict, bytes, dict]:
        return http_request(
            "GET", self.base + f"/api/v1/ocsp/staples/{fingerprint}")


def leaf_fingerprint(leaf_pem_path: Path) -> str:
    import hashlib
    cert = x509.load_pem_x509_certificate(leaf_pem_path.read_bytes())
    return hashlib.sha256(
        cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def build_multi_response_der(workdir: Path, fixtures: Path) -> bytes | None:
    """Build a 2-SingleResponse OCSP DER with the OpenSSL CLI (or None)."""
    try:
        leaf_cert = x509.load_pem_x509_certificate((fixtures / "leaf.pem").read_bytes())
        leaf2_cert = x509.load_pem_x509_certificate((fixtures / "leaf2.pem").read_bytes())
        expiry = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1)).strftime("%y%m%d%H%M%SZ")
        index = (
            f"V\t{expiry}\t\t{leaf_cert.serial_number:X}\tunknown\t/CN=leaf\n"
            f"V\t{expiry}\t\t{leaf2_cert.serial_number:X}\tunknown\t/CN=leaf2\n"
        )
        (workdir / "index.txt").write_text(index, encoding="utf-8")
        subprocess.run(
            ["openssl", "ocsp", "-issuer", str(fixtures / "ca.pem"),
             "-cert", str(fixtures / "leaf.pem"), "-cert", str(fixtures / "leaf2.pem"),
             "-reqout", str(workdir / "req.der"), "-no_nonce"],
            check=True, capture_output=True, timeout=30, cwd=workdir)
        subprocess.run(
            ["openssl", "ocsp", "-index", "index.txt",
             "-rsigner", str(fixtures / "ca.pem"), "-rkey", str(fixtures / "ca.key"),
             "-CA", str(fixtures / "ca.pem"),
             "-reqin", "req.der", "-respout", "multi.der",
             "-no_nonce", "-ndays", "1"],
            check=True, capture_output=True, timeout=30, cwd=workdir)
        return (workdir / "multi.der").read_bytes()
    except Exception as exc:  # openssl missing or responder hiccup
        print(f"  (multi-response fixture unavailable: {exc})")
        return None


# ---------------------------------------------------------------------------
# Main test flow
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base-url", default=None,
                        help="test an already-running server (restart checks are skipped)")
    parser.add_argument("--workdir", default=str(REPO_ROOT / "test-work" / "ocsp-selftest"),
                        help="directory for fixtures, store and the report")
    args = parser.parse_args()

    workdir = Path(args.workdir).resolve()
    workdir.mkdir(parents=True, exist_ok=True)
    fixtures = workdir / "fixtures"
    fx.generate(fixtures)

    leaf_pem = (fixtures / "leaf.pem").read_text(encoding="utf-8")
    ca_pem = (fixtures / "ca.pem").read_text(encoding="utf-8")
    other_ca_pem = (fixtures / "other-ca.pem").read_text(encoding="utf-8")
    leaf2_pem = (fixtures / "leaf2.pem").read_text(encoding="utf-8")
    leaf_cert = x509.load_pem_x509_certificate((fixtures / "leaf.pem").read_bytes())
    ca_cert = x509.load_pem_x509_certificate((fixtures / "ca.pem").read_bytes())
    ca_key = serialization.load_pem_private_key(
        (fixtures / "ca.key").read_bytes(), password=None)

    fp = leaf_fingerprint(fixtures / "leaf.pem")
    fp2 = leaf_fingerprint(fixtures / "leaf2.pem")
    clock = ThisUpdateClock()

    def good_der(status=x509_ocsp.OCSPCertStatus.GOOD, ttl_hours=1.0,
                 this_update=None, cert=None, **kw):
        now = dt.datetime.now(dt.timezone.utc)
        tu = this_update if this_update is not None else clock.next()
        return fx.build_ocsp_der(
            cert=cert or leaf_cert, issuer=ca_cert, signing_key=ca_key,
            status=status, this_update=tu,
            next_update=now + dt.timedelta(hours=ttl_hours), **kw)

    server: ManagedServer | None = None
    if args.base_url:
        base_url = args.base_url.rstrip("/")
        print(f"== testing running server at {base_url} (restart checks skipped) ==")
    else:
        store_dir = workdir / "store"
        if store_dir.exists():
            # The test owns this directory: start every managed run from an
            # empty store so record-count assertions are deterministic.
            shutil.rmtree(store_dir)
        server = ManagedServer(free_port(), store_dir, workdir / "server.log")
        server.start()
        base_url = server.base_url
        print(f"== managed server at {base_url} (store: {store_dir}) ==")

    client = OcspClient(base_url, leaf_pem, ca_pem)

    try:
        # ---------------- meta ----------------
        status, body, _raw, _h = http_request("GET", base_url + "/healthz")
        check("healthz ok", status == 200 and body.get("status") == "ok")
        check("healthz reports staple count", "ocsp_staples_stored" in body)
        status, _b, raw, _h = http_request("GET", base_url + "/docs")
        check("/docs served", status == 200 and b"swagger" in raw.lower())
        status, body, _raw, _h = http_request("GET", base_url + "/openapi.json")
        paths = body.get("paths", {})
        check("openapi lists OCSP endpoints",
              status == 200
              and "/api/v1/ocsp/staples" in paths
              and "/api/v1/ocsp/staples/{leaf_sha256}" in paths)

        # ---------------- happy path ----------------
        der1 = good_der()
        status, body = client.submit_der(der1)
        check("submit good -> 201 stored_new",
              status == 201 and body.get("outcome") == "stored_new"
              and body.get("stored") is True, json.dumps(body)[:300])
        rec = body.get("record", {})
        check("record metadata sane",
              rec.get("leaf_sha256") == fp
              and rec.get("certificate_status") == "good"
              and rec.get("leaf_serial_number") == format(leaf_cert.serial_number, "x"))
        ver = body.get("verification", {})
        check("verification checks all true",
              all(ver.get(k) is True for k in (
                  "leaf_issued_by_ca", "certid_matches", "ca_signature_valid",
                  "this_update_reached", "next_update_in_future"))
              and ver.get("single_response_count") == 1)

        status, _j, raw, headers = client.get(fp)
        check("GET returns the exact DER bytes",
              status == 200 and raw == der1
              and headers.get("content-type") == "application/ocsp-response")
        check("GET exposes X-OCSP-* metadata headers",
              headers.get("x-ocsp-cert-status") == "good"
              and headers.get("x-ocsp-leaf-sha256") == fp
              and "x-ocsp-next-update" in headers)

        # ---------------- idempotent retransmission ----------------
        status, body = client.submit_der(der1)
        check("identical retransmit -> 200 duplicate_identical",
              status == 200 and body.get("outcome") == "duplicate_identical"
              and body.get("stored") is False, json.dumps(body)[:300])

        # ---------------- same thisUpdate, different bytes ----------------
        tu1 = x509_ocsp.load_der_ocsp_response(der1).this_update_utc
        conflict_der = good_der(this_update=tu1, ttl_hours=2.0)
        status, body = client.submit_der(conflict_der)
        check("same thisUpdate different bytes -> 409 THIS_UPDATE_CONFLICT",
              status == 409 and body.get("error", {}).get("code") == "THIS_UPDATE_CONFLICT",
              json.dumps(body)[:300])
        status, _j, raw, _h = client.get(fp)
        check("conflict left stored record intact", status == 200 and raw == der1)

        # ---------------- stale thisUpdate ----------------
        stale_der = good_der(this_update=tu1 - dt.timedelta(seconds=30))
        status, body = client.submit_der(stale_der)
        check("older thisUpdate -> 409 STALE_THIS_UPDATE",
              status == 409 and body.get("error", {}).get("code") == "STALE_THIS_UPDATE",
              json.dumps(body)[:300])
        status, _j, raw, _h = client.get(fp)
        check("stale left stored record intact", status == 200 and raw == der1)

        # ---------------- verification negative matrix ----------------
        def expect_400(name: str, der: bytes, code: str,
                       leaf: str | None = None, ca: str | None = None) -> None:
            st, bd = client.submit_der(der, leaf_pem=leaf, ca_pem=ca)
            check(f"{name} -> 400 {code}",
                  st == 400 and bd.get("error", {}).get("code") == code,
                  json.dumps(bd)[:300])

        expect_400("bad CA signature", (fixtures / "ocsp_bad_sig.der").read_bytes(),
                   "OCSP_SIGNATURE_INVALID")
        expect_400("CertID wrong serial", (fixtures / "ocsp_wrong_serial.der").read_bytes(),
                   "CERTID_MISMATCH")
        expect_400("expired response", (fixtures / "ocsp_expired.der").read_bytes(),
                   "OCSP_EXPIRED")
        expect_400("not-yet-valid response",
                   (fixtures / "ocsp_not_yet_valid.der").read_bytes(), "OCSP_NOT_YET_VALID")
        expect_400("missing nextUpdate",
                   (fixtures / "ocsp_no_next_update.der").read_bytes(), "OCSP_NO_NEXT_UPDATE")
        expect_400("wrong issuing CA", der1, "ISSUANCE_MISMATCH", ca=other_ca_pem)
        leaf2_as_leaf = (fixtures / "leaf2.pem").read_text(encoding="utf-8")
        expect_400("response for another cert", der1, "CERTID_MISMATCH", leaf=leaf2_as_leaf)

        unsuccessful = x509_ocsp.OCSPResponseBuilder.build_unsuccessful(
            x509_ocsp.OCSPResponseStatus.TRY_LATER).public_bytes(serialization.Encoding.DER)
        expect_400("unsuccessful response status", unsuccessful, "OCSP_RESPONSE_STATUS")

        multi_der = build_multi_response_der(workdir, fixtures)
        if multi_der is not None:
            expect_400("multi SingleResponse", multi_der, "OCSP_MULTI_RESPONSE")
        else:
            check("multi SingleResponse -> 400 OCSP_MULTI_RESPONSE", False,
                  "could not build multi-response fixture (openssl CLI unavailable?)")

        st, bd = client.submit_payload({
            "leaf_certificate": leaf_pem, "issuer_certificate": ca_pem,
            "ocsp_response_der": "!!! not base64 !!!"})
        check("invalid base64 -> 400 INVALID_REQUEST",
              st == 400 and bd.get("error", {}).get("code") == "INVALID_REQUEST")
        st, bd = client.submit_payload({
            "leaf_certificate": leaf_pem, "issuer_certificate": ca_pem,
            "ocsp_response_der": base64.b64encode(b"\x30\x03\x01\x01\xff").decode()})
        check("garbage DER -> 400 INVALID_OCSP_DER",
              st == 400 and bd.get("error", {}).get("code") == "INVALID_OCSP_DER")
        st, bd = client.submit_payload({
            "leaf_certificate": "not a pem", "issuer_certificate": ca_pem,
            "ocsp_response_der": base64.b64encode(der1).decode()})
        check("bad leaf PEM -> 400 INVALID_PEM",
              st == 400 and bd.get("error", {}).get("code") == "INVALID_PEM")
        st, bd = client.submit_payload({"leaf_certificate": leaf_pem})
        check("missing fields -> 422", st == 422)

        status, _j, raw, _h = client.get(fp)
        check("all verification failures kept the stored record",
              status == 200 and raw == der1)

        # ---------------- fingerprint handling ----------------
        status, body, _raw, _h = client.get("zzzz")
        check("malformed fingerprint -> 400 INVALID_FINGERPRINT",
              status == 400 and body.get("error", {}).get("code") == "INVALID_FINGERPRINT")
        status, body, _raw, _h = client.get("ab" * 32)
        check("unknown fingerprint -> 404 STAPLE_NOT_FOUND",
              status == 404 and body.get("error", {}).get("code") == "STAPLE_NOT_FOUND")

        # ---------------- revoked / unknown stop-issuance ----------------
        revoked_der = good_der(status=x509_ocsp.OCSPCertStatus.REVOKED,
                               revocation_time=dt.datetime.now(dt.timezone.utc)
                               - dt.timedelta(seconds=5),
                               revocation_reason=x509.ReasonFlags.key_compromise)
        status, body = client.submit_der(revoked_der)
        check("newer revoked stored", status in (200, 201) and body.get("stored") is True
              and body.get("record", {}).get("certificate_status") == "revoked",
              json.dumps(body)[:300])
        status, body, _raw, _h = client.get(fp)
        check("revoked stops issuance immediately (409 STAPLE_REVOKED)",
              status == 409 and body.get("error", {}).get("code") == "STAPLE_REVOKED")

        unknown_der = good_der(status=x509_ocsp.OCSPCertStatus.UNKNOWN)
        status, body = client.submit_der(unknown_der)
        check("newer unknown stored", status in (200, 201) and body.get("stored") is True)
        status, body, _raw, _h = client.get(fp)
        check("unknown stops issuance immediately (409 STAPLE_UNKNOWN)",
              status == 409 and body.get("error", {}).get("code") == "STAPLE_UNKNOWN")

        der_good_again = good_der()
        status, body = client.submit_der(der_good_again)
        check("newer good accepted after unknown", status in (200, 201))
        status, _j, raw, _h = client.get(fp)
        check("issuance resumes with newer good", status == 200 and raw == der_good_again)

        # ---------------- live expiry (到期停发) ----------------
        now = dt.datetime.now(dt.timezone.utc)
        short_der = fx.build_ocsp_der(
            cert=leaf_cert, issuer=ca_cert, signing_key=ca_key,
            status=x509_ocsp.OCSPCertStatus.GOOD,
            this_update=clock.next(),
            next_update=now + dt.timedelta(seconds=5))
        status, body = client.submit_der(short_der)
        check("short-lived good stored", status in (200, 201))
        status, _j, raw, _h = client.get(fp)
        check("served before nextUpdate", status == 200 and raw == short_der)
        deadline = time.time() + 15
        expired_status = None
        while time.time() < deadline:
            expired_status, body, _raw, _h = client.get(fp)
            if expired_status == 409:
                break
            time.sleep(0.5)
        check("expiry stops issuance (409 STAPLE_EXPIRED after nextUpdate)",
              expired_status == 409
              and body.get("error", {}).get("code") == "STAPLE_EXPIRED",
              f"last status={expired_status}")

        der_baseline = good_der()
        status, body = client.submit_der(der_baseline)
        check("newer good accepted after expiry", status in (200, 201))
        status, _j, raw, _h = client.get(fp)
        check("issuance resumes after expiry + newer good",
              status == 200 and raw == der_baseline)

        # ---------------- concurrency storm (并发补交) ----------------
        storm_n = 24
        storm_ders = [good_der() for _ in range(storm_n)]  # increasing thisUpdate
        newest_der = storm_ders[-1]
        shuffled = list(storm_ders)
        # deterministic interleave: newest lands mid-flight, not last
        shuffled = shuffled[::2] + shuffled[1::2]

        get_results: list[tuple[int, bytes]] = []
        stop_gets = threading.Event()

        def getter() -> None:
            while not stop_gets.is_set():
                st, _j, raw, _h = client.get(fp)
                get_results.append((st, raw))

        get_threads = [threading.Thread(target=getter) for _ in range(4)]
        for t in get_threads:
            t.start()
        with ThreadPoolExecutor(max_workers=12) as pool:
            post_results = list(pool.map(client.submit_der, shuffled))
        stop_gets.set()
        for t in get_threads:
            t.join(timeout=10)

        n_stored = sum(1 for st, bd in post_results
                       if st in (200, 201) and bd.get("stored") is True)
        n_stale = sum(1 for st, bd in post_results
                      if st == 409 and bd.get("error", {}).get("code") == "STALE_THIS_UPDATE")
        n_other = storm_n - n_stored - n_stale
        check("storm: every submission either stored or stale",
              n_other == 0 and n_stored >= 1,
              f"stored={n_stored} stale={n_stale} other={n_other}")
        status, _j, raw, _h = client.get(fp)
        check("storm: newest thisUpdate wins regardless of arrival order",
              status == 200 and raw == newest_der)
        valid_bodies = {d for d in storm_ders} | {der_baseline}
        check("storm: concurrent GETs always 200 with a stored DER",
              len(get_results) > 0
              and all(st == 200 and raw in valid_bodies for st, raw in get_results),
              f"gets={len(get_results)} bad="
              f"{sum(1 for st, raw in get_results if st != 200 or raw not in valid_bodies)}")

        # ---------------- concurrent identical retransmit ----------------
        dup_der = good_der()
        with ThreadPoolExecutor(max_workers=8) as pool:
            dup_results = list(pool.map(client.submit_der, [dup_der] * 8))
        n_new = sum(1 for st, bd in dup_results if bd.get("outcome") != "duplicate_identical")
        n_dup = sum(1 for st, bd in dup_results if bd.get("outcome") == "duplicate_identical")
        check("concurrent identical retransmits: exactly one stored, rest duplicates",
              n_new == 1 and n_dup == 7 and all(st == 200 for st, _bd in dup_results),
              f"stored={n_new} dup={n_dup} statuses={[st for st, _ in dup_results]}")
        status, _j, raw, _h = client.get(fp)
        check("identical storm serves the same DER", status == 200 and raw == dup_der)

        # ---------------- restart persistence ----------------
        if server is not None:
            # leaf2: a good response that expires while the server is down.
            leaf2_cert = x509.load_pem_x509_certificate((fixtures / "leaf2.pem").read_bytes())
            now = dt.datetime.now(dt.timezone.utc)
            short2_der = fx.build_ocsp_der(
                cert=leaf2_cert, issuer=ca_cert, signing_key=ca_key,
                status=x509_ocsp.OCSPCertStatus.GOOD,
                this_update=clock.next(),
                next_update=now + dt.timedelta(seconds=4))
            client2 = OcspClient(base_url, leaf2_pem, ca_pem)
            status, body = client2.submit_der(short2_der)
            check("leaf2 short-lived good stored before restart", status in (200, 201))
            short2_next_update = body.get("record", {}).get("next_update")

            store_files = list((workdir / "store").glob("*.json"))
            check("store dir holds one JSON record per leaf",
                  len(store_files) == 2, f"files={sorted(p.name for p in store_files)}")

            time.sleep(5)  # let leaf2's response expire
            server.restart()

            status, body, _raw, _h = http_request("GET", base_url + "/healthz")
            check("healthz after restart reports restored records",
                  status == 200 and body.get("ocsp_staples_stored") == 2,
                  json.dumps(body)[:200])
            status, _j, raw, _h = client.get(fp)
            check("restart: leaf1 record restored, still served",
                  status == 200 and raw == dup_der)
            status, body, _raw, _h = client2.get(fp2)
            check("restart: leaf2 expiry restored (409 STAPLE_EXPIRED, same nextUpdate)",
                  status == 409
                  and body.get("error", {}).get("code") == "STAPLE_EXPIRED"
                  and body.get("error", {}).get("details", {})
                  .get("record", {}).get("next_update") == short2_next_update,
                  json.dumps(body)[:300])

            der_after_restart = good_der()
            status, body = client.submit_der(der_after_restart)
            check("submissions still work after restart",
                  status in (200, 201) and body.get("stored") is True)
            status, _j, raw, _h = client.get(fp)
            check("post-restart update served", status == 200 and raw == der_after_restart)
        else:
            print("  (restart persistence checks skipped: --base-url mode)")

    finally:
        if server is not None:
            server.stop()

    # ---------------- report ----------------
    passed = sum(1 for _n, ok, _d in CHECKS if ok)
    failed = len(CHECKS) - passed
    report = ["OCSP stapling self-test report",
              f"base: {base_url}", ""]
    report += [f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" -- {d}" if d and not ok else "")
               for name, ok, d in CHECKS]
    report.append(f"== RESULT: {passed} passed, {failed} failed, {len(CHECKS)} total ==")
    (workdir / "ocsp-selftest-report.txt").write_text("\n".join(report) + "\n",
                                                      encoding="utf-8")
    print(f"\n== RESULT: {passed} passed, {failed} failed, {len(CHECKS)} total ==")
    print(f"report: {workdir / 'ocsp-selftest-report.txt'}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

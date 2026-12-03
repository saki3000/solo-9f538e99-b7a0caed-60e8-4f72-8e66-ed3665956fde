#!/usr/bin/env python3
"""End-to-end self-test for the Edge HTTPS Chain Planner.

Runs entirely with the Python standard library plus the OpenSSL CLI:

1. Generates the cross-sign / no-common-chain PKI with scripts/make_fixtures.sh.
2. Asserts the fixture really contains two certificates with the SAME subject
   and the SAME public key but different DER (the cross-signed pair A/B).
3. Calls the running FastAPI service (default http://127.0.0.1:8000).
4. Independently brute-forces EVERY ordered candidate subset and verifies each
   chain with its own `openssl verify` invocation (strict trust-root isolation)
   to compute the true per-group / common minimum DER sizes.
5. Compares the API answers against that oracle and exercises validation,
   activation-time expiry, hostname mismatch and tight-cap cases.

Usage:
  python3 scripts/selftest.py [--base-url http://127.0.0.1:8000]
                              [--fixtures-dir /workspace/test-work/selftest-pki]
"""

from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.DOTALL)
DOMAIN = "gsb-example.test"

CHECKS: list[tuple[str, bool, str]] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    CHECKS.append((name, bool(cond), detail))
    print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not cond else ""))


def split_pem_blocks(text: str) -> list[str]:
    return [m.group(0).strip() + "\n" for m in PEM_RE.finditer(text)]


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def openssl_der(path: Path) -> bytes:
    p = subprocess.run(
        ["openssl", "x509", "-in", str(path), "-outform", "DER"],
        capture_output=True, check=True,
    )
    return p.stdout


def der_size(path: Path) -> int:
    return len(openssl_der(path))


def x509_text(path: Path, *args: str) -> str:
    p = subprocess.run(
        ["openssl", "x509", "-in", str(path), "-noout", *args],
        capture_output=True, text=True, check=True,
    )
    return p.stdout.strip()


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def epoch_of_iso(iso: str) -> int:
    return int(datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp())


def ossl_verify(chain_pem: str, roots_pem: str, epoch: int, domain: str) -> tuple[bool, str]:
    """Independent OpenSSL verification with the same strict trust isolation."""
    blocks = split_pem_blocks(chain_pem)
    leaf_block = blocks[0]
    untrusted = "".join(blocks[1:])
    env = {k: v for k, v in os.environ.items() if k not in ("SSL_CERT_FILE", "SSL_CERT_DIR", "SSL_CERT_PATH")}
    env["LANG"] = "C.UTF-8"
    with tempfile.TemporaryDirectory(prefix="selftest-ossl-") as d:
        dpath = Path(d)
        (dpath / "leaf.pem").write_text(leaf_block, encoding="utf-8")
        (dpath / "roots.pem").write_text(roots_pem, encoding="utf-8")
        argv = [
            "openssl", "verify",
            "-no-CAfile", "-no-CApath", "-no-CAstore",
            "-CAfile", "roots.pem",
            "-attime", str(epoch),
            "-purpose", "sslserver",
            "-verify_hostname", domain,
        ]
        if untrusted.strip():
            (dpath / "untrusted.pem").write_text(untrusted, encoding="utf-8")
            argv += ["-untrusted", "untrusted.pem"]
        argv += ["leaf.pem"]
        p = subprocess.run(argv, cwd=dpath, env=env, capture_output=True, text=True, timeout=40)
    return p.returncode == 0, ((p.stdout or "") + (p.stderr or "")).strip()


def post_json(base: str, payload: dict) -> tuple[int, dict]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        base.rstrip("/") + "/api/v1/chain/plan",
        data=body, headers={"Content-Type": "application/json"}, method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"_raw": raw}


def get(base: str, path: str) -> tuple[int, str]:
    try:
        with urllib.request.urlopen(base.rstrip("/") + path, timeout=30) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")


def build_payload(fx: Path, *, candidates: list[str], activation: str, cap: int,
                  domain: str = DOMAIN) -> dict:
    return {
        "domain": domain,
        "activation_time": activation,
        "max_chain_bytes": cap,
        "leaf_certificate": read(fx / "leaf.pem"),
        "intermediate_certificates": [read(fx / name) for name in candidates],
        "groups": [
            {"name": "legacy-terminals", "trust_roots": [read(fx / "root_old.pem")]},
            {"name": "new-terminals", "trust_roots": [read(fx / "root_new.pem")]},
        ],
    }


def oracle(fx: Path, cand_files: list[str], activation: str, domain: str):
    """Brute-force every ordered subset; return per-group and common minima."""
    epoch = epoch_of_iso(activation)
    leaf_pem = read(fx / "leaf.pem")
    leaf_size = der_size(fx / "leaf.pem")
    cand_pems = [read(fx / n) for n in cand_files]
    cand_sizes = [der_size(fx / n) for n in cand_files]
    roots = {
        "legacy-terminals": read(fx / "root_old.pem"),
        "new-terminals": read(fx / "root_new.pem"),
    }
    per_group_min = {g: None for g in roots}
    common_min = None
    sequences_checked = 0
    for k in range(len(cand_files) + 1):
        for perm in itertools.permutations(range(len(cand_files)), k):
            sequences_checked += 1
            chain_pem = leaf_pem + "".join(cand_pems[i] for i in perm)
            size = leaf_size + sum(cand_sizes[i] for i in perm)
            results = {}
            for g, roots_pem in roots.items():
                ok, _out = ossl_verify(chain_pem, roots_pem, epoch, domain)
                results[g] = ok
                if ok and (per_group_min[g] is None or size < per_group_min[g][0]):
                    per_group_min[g] = (size, perm, chain_pem)
            if all(results.values()) and (common_min is None or size < common_min[0]):
                common_min = (size, perm, chain_pem)
    return {
        "epoch": epoch,
        "leaf_size": leaf_size,
        "cand_sizes": cand_sizes,
        "per_group_min": per_group_min,
        "common_min": common_min,
        "sequences_checked": sequences_checked,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", default=os.environ.get("API_BASE", "http://127.0.0.1:8000"))
    ap.add_argument("--fixtures-dir", default=str(REPO_ROOT / "test-work" / "selftest-pki"))
    args = ap.parse_args()
    fx = Path(args.fixtures_dir)

    print(f"== self-test against {args.base_url} ==")
    print(f"== fixtures dir: {fx} ==")

    # ---- 0. service reachable + /docs ----
    code, body = get(args.base_url, "/healthz")
    check("GET /healthz 200", code == 200 and '"status":"ok"' in body.replace(" ", ""), body[:200])
    code, docs = get(args.base_url, "/docs")
    check("GET /docs serves Swagger UI", code == 200 and "swagger" in docs.lower(), f"status={code}")
    code, bundle = get(args.base_url, "/static/swagger/swagger-ui-bundle.js")
    check("vendored Swagger bundle served offline",
          code == 200 and len(bundle) > 500_000 and "webpackUniversalModuleDefinition" in bundle,
          f"status={code} bytes={len(bundle)}")
    code, css = get(args.base_url, "/static/swagger/swagger-ui.css")
    check("vendored Swagger CSS served", code == 200 and ".swagger-ui" in css, f"status={code}")
    code, spec = get(args.base_url, "/openapi.json")
    check("OpenAPI exposes POST /api/v1/chain/plan",
          code == 200 and "/api/v1/chain/plan" in spec, f"status={code}")

    # ---- 1. generate PKI ----
    gen = subprocess.run(
        ["bash", str(REPO_ROOT / "scripts" / "make_fixtures.sh"), str(fx), DOMAIN],
        capture_output=True, text=True, timeout=240,
    )
    if gen.returncode != 0:
        print(gen.stdout[-3000:])
        print(gen.stderr[-3000:])
        check("fixture generation", False, f"make_fixtures.sh rc={gen.returncode}")
        return _report()
    check("fixture generation with OpenSSL", all((fx / n).exists() for n in
          ["leaf.pem", "root_old.pem", "root_new.pem", "i_old.pem", "i_newcross.pem",
           "x_oldroot_by_new.pem", "x_newroot_by_old.pem"]))

    # ---- 2. prove the cross-signed same-name/same-key pair ----
    subj_a = x509_text(fx / "i_old.pem", "-subject")
    subj_b = x509_text(fx / "i_newcross.pem", "-subject")
    key_a = x509_text(fx / "i_old.pem", "-pubkey")
    key_b = x509_text(fx / "i_newcross.pem", "-pubkey")
    der_a = openssl_der(fx / "i_old.pem")
    der_b = openssl_der(fx / "i_newcross.pem")
    check("A/B share subject DN", subj_a == subj_b, f"{subj_a} vs {subj_b}")
    check("A/B share identical public key", key_a == key_b)
    check("A/B are distinct DER certificates (cross signatures differ)",
          hashlib.sha256(der_a).hexdigest() != hashlib.sha256(der_b).hexdigest())
    iss_a = x509_text(fx / "i_old.pem", "-issuer")
    iss_b = x509_text(fx / "i_newcross.pem", "-issuer")
    check("A/B have different issuers", iss_a != iss_b, f"{iss_a} | {iss_b}")

    activation = now_iso()
    epoch = epoch_of_iso(activation)
    cap = 20000
    cross_files = ["i_old.pem", "i_newcross.pem", "x_oldroot_by_new.pem", "x_newroot_by_old.pem"]
    nocommon_files = ["i_old.pem", "i_newcross.pem"]

    # Write ready-to-paste payloads for manual /docs experimentation.
    (fx / "request-cross.json").write_text(
        json.dumps(build_payload(fx, candidates=cross_files, activation=activation, cap=cap), indent=2),
        encoding="utf-8")
    (fx / "request-nocommon.json").write_text(
        json.dumps(build_payload(fx, candidates=nocommon_files, activation=activation, cap=cap), indent=2),
        encoding="utf-8")

    # ---- 3. oracle for the cross candidate set ----
    print("== running independent brute-force oracle for cross set (65 sequences x 2 groups) ==")
    oracle_cross = oracle(fx, cross_files, activation, DOMAIN)
    check("oracle: a common chain exists for cross set", oracle_cross["common_min"] is not None,
          f"common_min={oracle_cross['common_min'][0] if oracle_cross['common_min'] else None}")

    # ---- 4. API: cross scenario ----
    code, resp = post_json(args.base_url, build_payload(
        fx, candidates=cross_files, activation=activation, cap=cap))
    check("cross request HTTP 200", code == 200, f"status={code} body={json.dumps(resp)[:400]}")
    if code == 200:
        check("cross status = common_chain_found", resp.get("status") == "common_chain_found",
              resp.get("status"))
        api_size = resp.get("chain_der_bytes")
        oracle_size = oracle_cross["common_min"][0] if oracle_cross["common_min"] else None
        check("API common chain is byte-optimal vs brute-force OpenSSL oracle",
              api_size == oracle_size, f"api={api_size} oracle={oracle_size}")
        check("API chain within cap", isinstance(api_size, int) and api_size <= cap)
        sel_sum = sum(c["der_bytes"] for c in resp.get("selected_certificates", []))
        check("reported size equals sum of selected DER bytes", api_size == sel_sum,
              f"reported={api_size} sum={sel_sum}")
        chain = resp.get("chain", "")
        # Re-verify the exact returned chain string independently for both groups.
        for g, root_file in [("legacy-terminals", "root_old.pem"), ("new-terminals", "root_new.pem")]:
            ok, out = ossl_verify(chain, read(fx / root_file), epoch, DOMAIN)
            check(f"returned chain independently OpenSSL-OK for {g}", ok, out[-300:])
        gr = {r["group"]: r for r in resp.get("group_results", [])}
        for g in ("legacy-terminals", "new-terminals"):
            v = gr.get(g, {}).get("verification", {})
            check(f"API group_results[{g}].verification.ok", v.get("ok") is True, v.get("output", "")[-200:])
            check(f"API used -attime/-purpose/-verify_hostname for {g}",
                  any("-attime" in c for c in v.get("command", []))
                  and any("sslserver" in c for c in v.get("command", []))
                  and any(DOMAIN in c for c in v.get("command", [])))
        # The winning chain must actually use a cross/bridge certificate (not just A or B).
        selected_sha = {c["sha256"] for c in resp.get("selected_certificates", [])}
        bridge_shas = {hashlib.sha256(openssl_der(fx / n)).hexdigest()
                       for n in ("x_oldroot_by_new.pem", "x_newroot_by_old.pem")}
        used_bridge = bool(selected_sha & bridge_shas)
        check("optimal common chain uses a root-bridge cross certificate", used_bridge,
              f"selected={[c['common_name'] for c in resp.get('selected_certificates', [])]}")
        check("search stats reported", resp.get("search", {}).get("candidates_usable") == 4,
              json.dumps(resp.get("search", {}))[:300])

    # ---- 5. oracle + API: no-common scenario (A/B only) ----
    print("== running independent brute-force oracle for nocommon set (5 sequences x 2 groups) ==")
    oracle_nc = oracle(fx, nocommon_files, activation, DOMAIN)
    check("oracle: NO common chain for A/B-only set", oracle_nc["common_min"] is None)
    for g in ("legacy-terminals", "new-terminals"):
        check(f"oracle: {g} standalone solution exists", oracle_nc["per_group_min"][g] is not None)

    code, resp = post_json(args.base_url, build_payload(
        fx, candidates=nocommon_files, activation=activation, cap=cap))
    check("nocommon request HTTP 200", code == 200, f"status={code} body={json.dumps(resp)[:400]}")
    if code == 200:
        check("nocommon status = no_common_chain", resp.get("status") == "no_common_chain",
              resp.get("status"))
        plans = {p["group"]: p for p in resp.get("group_plans", [])}
        check("nocommon returns plans for both groups",
              set(plans) == {"legacy-terminals", "new-terminals"}, str(list(plans)))
        for g in ("legacy-terminals", "new-terminals"):
            p = plans.get(g, {})
            om = oracle_nc["per_group_min"][g]
            check(f"{g}: individually_configurable=true", p.get("individually_configurable") is True,
                  json.dumps(p.get("failure"))[:300])
            check(f"{g}: standalone size matches oracle minimum",
                  p.get("chain_der_bytes") == (om[0] if om else None),
                  f"api={p.get('chain_der_bytes')} oracle={om[0] if om else None}")
            if p.get("chain"):
                ok, out = ossl_verify(p["chain"], read(fx / ("root_old.pem" if g.startswith("legacy") else "root_new.pem")),
                                       epoch, DOMAIN)
                check(f"{g}: returned standalone chain independently verifies", ok, out[-200:])
                check(f"{g}: plan verification.ok", p.get("verification", {}).get("ok") is True)
            check(f"{g}: fits shared cap", p.get("within_shared_limit") is True
                  and (p.get("chain_der_bytes") or 0) <= cap)

    # ---- 6. tight shared cap: each group alone fits, common does not ----
    leaf_s = der_size(fx / "leaf.pem")
    a_s = der_size(fx / "i_old.pem")
    b_s = der_size(fx / "i_newcross.pem")
    tight_cap = leaf_s + max(a_s, b_s) + 64
    code, resp = post_json(args.base_url, build_payload(
        fx, candidates=cross_files, activation=activation, cap=tight_cap))
    check("tight-cap request HTTP 200", code == 200, f"status={code}")
    if code == 200:
        check("tight cap -> no_common_chain", resp.get("status") == "no_common_chain",
              f"cap={tight_cap} status={resp.get('status')}")
        plans = {p["group"]: p for p in resp.get("group_plans", [])}
        for g in ("legacy-terminals", "new-terminals"):
            p = plans.get(g, {})
            check(f"tight cap: {g} still individually configurable within {tight_cap}B",
                  p.get("individually_configurable") is True
                  and (p.get("chain_der_bytes") or 0) <= tight_cap,
                  f"plan_size={p.get('chain_der_bytes')} failure={p.get('failure')}")

    # ---- 7. activation time in the future -> expiry is enforced ----
    future = "2030-01-01T00:00:00Z"
    code, resp = post_json(args.base_url, build_payload(
        fx, candidates=cross_files, activation=future, cap=cap))
    check("future-time request HTTP 200", code == 200, f"status={code}")
    if code == 200:
        check("future activation -> no_common_chain", resp.get("status") == "no_common_chain",
              resp.get("status"))
        blob = json.dumps(resp)
        check("future activation: OpenSSL expiry error surfaced", "has expired" in blob,
              "no expiry text in response")
        plans = resp.get("group_plans", [])
        check("future activation: no group configurable",
              all(p.get("individually_configurable") is False for p in plans) and len(plans) == 2)

    # ---- 8. wrong domain -> hostname check enforced ----
    code, resp = post_json(args.base_url, build_payload(
        fx, candidates=cross_files, activation=activation, cap=cap, domain="wrong.example"))
    check("wrong-domain request HTTP 200", code == 200, f"status={code}")
    if code == 200:
        check("wrong domain -> no_common_chain", resp.get("status") == "no_common_chain",
              resp.get("status"))
        check("wrong domain: OpenSSL hostname mismatch surfaced",
              "hostname mismatch" in json.dumps(resp), "no mismatch text")

    # ---- 9. request validation ----
    bad13 = build_payload(fx, candidates=nocommon_files, activation=activation, cap=cap)
    bad13["intermediate_certificates"] = [read(fx / "i_old.pem")] * 13
    code, resp = post_json(args.base_url, bad13)
    check("13 candidates rejected with 422", code == 422, f"status={code}")

    bad_pem = build_payload(fx, candidates=nocommon_files, activation=activation, cap=cap)
    bad_pem["leaf_certificate"] = "-----BEGIN CERTIFICATE-----\nnot-a-real-cert\n-----END CERTIFICATE-----\n"
    code, resp = post_json(args.base_url, bad_pem)
    check("garbage leaf PEM rejected with 400 INVALID_PEM",
          code == 400 and resp.get("error", {}).get("code") == "INVALID_PEM",
          f"status={code} body={json.dumps(resp)[:200]}")

    no_groups = build_payload(fx, candidates=nocommon_files, activation=activation, cap=cap)
    no_groups["groups"] = []
    code, _resp = post_json(args.base_url, no_groups)
    check("empty groups rejected with 422", code == 422, f"status={code}")

    bad_time = build_payload(fx, candidates=nocommon_files, activation="not-a-time", cap=cap)
    code, resp = post_json(args.base_url, bad_time)
    check("invalid activation time rejected with 400", code == 400, f"status={code}")

    return _report(fx)


def _report(fx: Path | None = None) -> int:
    passed = sum(1 for _, ok, _ in CHECKS if ok)
    failed = len(CHECKS) - passed
    print(f"\n== RESULT: {passed} passed, {failed} failed, {len(CHECKS)} total ==")
    if fx is not None:
        report = fx / "selftest-report.txt"
        lines = [f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  -- {detail}" if (detail and not ok) else "")
                 for name, ok, detail in CHECKS]
        report.write_text("\n".join(lines) + f"\n\n{passed} passed, {failed} failed\n", encoding="utf-8")
        print(f"report written: {report}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

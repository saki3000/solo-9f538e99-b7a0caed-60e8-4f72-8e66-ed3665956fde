#!/usr/bin/env python3
"""Build a ready-to-paste PlanRequest JSON from make_fixtures.sh output.

Examples:
  python3 scripts/payload_from_fixtures.py cross test-work/selftest-pki \
      --out test-work/request-cross.json
  python3 scripts/payload_from_fixtures.py nocommon test-work/selftest-pki
  python3 scripts/payload_from_fixtures.py cross <fixtures-dir> --tight

The activation instant defaults to the current UTC time (so it is never before
the freshly generated certificates' notBefore).
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

CROSS_CANDIDATES = [
    "i_old.pem",
    "i_newcross.pem",
    "x_oldroot_by_new.pem",
    "x_newroot_by_old.pem",
]
NOCOMMON_CANDIDATES = ["i_old.pem", "i_newcross.pem"]


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def der_size(path: Path) -> int:
    return len(subprocess.run(
        ["openssl", "x509", "-in", str(path), "-outform", "DER"],
        capture_output=True, check=True,
    ).stdout)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("scenario", choices=["cross", "nocommon"])
    ap.add_argument("fixtures_dir", type=Path)
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--cap", type=int, default=20000)
    ap.add_argument("--tight", action="store_true",
                    help="use a cap that admits each single branch but not the common chain")
    ap.add_argument("--domain", default="gsb-example.test")
    args = ap.parse_args()
    fx: Path = args.fixtures_dir
    if not fx.is_dir():
        print(f"fixtures directory not found: {fx} (run scripts/make_fixtures.sh first)", file=sys.stderr)
        return 2

    candidates = CROSS_CANDIDATES if args.scenario == "cross" else NOCOMMON_CANDIDATES
    cap = args.cap
    if args.tight:
        cap = der_size(fx / "leaf.pem") + max(
            der_size(fx / "i_old.pem"), der_size(fx / "i_newcross.pem")) + 64

    activation = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    payload = {
        "domain": args.domain,
        "activation_time": activation,
        "max_chain_bytes": cap,
        "leaf_certificate": read(fx / "leaf.pem"),
        "intermediate_certificates": [read(fx / name) for name in candidates],
        "groups": [
            {"name": "legacy-terminals", "trust_roots": [read(fx / "root_old.pem")]},
            {"name": "new-terminals", "trust_roots": [read(fx / "root_new.pem")]},
        ],
    }
    text = json.dumps(payload, indent=2)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text + "\n", encoding="utf-8")
        print(f"wrote {args.out} (cap={cap}, activation={activation}, candidates={len(candidates)})")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())

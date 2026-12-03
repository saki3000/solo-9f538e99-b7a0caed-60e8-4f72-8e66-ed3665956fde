"""OpenSSL CLI verification of the exact deployed chain PEM.

For every terminal group the planner writes the *same* ordered chain string
that is returned to the caller into a temporary directory and runs::

    openssl verify \
        -no-CAfile -no-CApath -no-CAstore \
        -CAfile <group-roots.pem> \
        [-untrusted <chain-minus-leaf.pem>] \
        -attime <activation epoch seconds> \
        -purpose sslserver \
        -verify_hostname <domain> \
        leaf.pem

Only the group's own trusted roots are loaded as trust anchors: the default
CA file/path/store are explicitly disabled and SSL_CERT_* environment variables
are scrubbed.  Validity at the activation instant (``-attime``), TLS server
purpose (``-purpose sslserver``) and the DNS name (``-verify_hostname``) are all
enforced by OpenSSL itself.

The result (exit code, combined output, exact argv and OpenSSL version) is
returned and embedded in the API response for auditability.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import tempfile
from dataclasses import dataclass, field

from .certstore import split_pem_blocks

# Environment variables that could make OpenSSL load extra trust anchors.
_SCRUB_ENV = ("SSL_CERT_FILE", "SSL_CERT_DIR", "SSL_CERT_PATH")


@dataclass
class VerifyOutcome:
    ok: bool
    returncode: int | None
    output: str
    argv: list[str]
    openssl_version: str
    timed_out: bool = False
    error: str | None = None

    def to_dto(self) -> dict:
        return {
            "ok": self.ok,
            "returncode": self.returncode,
            "timed_out": self.timed_out,
            "command": self.argv,
            "output": self.output.strip(),
            "openssl_version": self.openssl_version,
            "error": self.error,
        }


class OpenSSLVerifier:
    """Memoizing wrapper around the ``openssl verify`` command."""

    def __init__(self, binary: str = "openssl", timeout: float = 30.0) -> None:
        self.binary = binary
        self.timeout = timeout
        self._version = self._detect_version()
        self._no_castore = self._detect_no_castore()
        self._cache: dict[str, VerifyOutcome] = {}
        # Number of actual subprocess invocations (cache misses).
        self.invocations = 0

    def _detect_version(self) -> str:
        try:
            proc = subprocess.run(
                [self.binary, "version"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            return (proc.stdout or proc.stderr).strip()
        except Exception as exc:  # pragma: no cover - environment issue
            return f"{self.binary} (version unavailable: {exc})"

    def _detect_no_castore(self) -> bool:
        """Some OpenSSL builds lack the -no-CAstore verify flag."""
        try:
            proc = subprocess.run(
                [self.binary, "verify", "-help"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            return "-no-CAstore" in ((proc.stdout or "") + (proc.stderr or ""))
        except Exception:
            return False

    @property
    def version(self) -> str:
        return self._version

    def verify_chain(
        self,
        *,
        chain_pem: str,
        roots_pem: str,
        activation_epoch: int,
        domain: str,
    ) -> VerifyOutcome:
        cache_key = "|".join(
            [
                hashlib.sha256(chain_pem.encode("utf-8")).hexdigest(),
                hashlib.sha256(roots_pem.encode("utf-8")).hexdigest(),
                str(activation_epoch),
                domain,
            ]
        )
        cached = self._cache.get(cache_key)
        if cached is not None:
            return cached

        outcome = self._run(
            chain_pem=chain_pem,
            roots_pem=roots_pem,
            activation_epoch=activation_epoch,
            domain=domain,
        )
        self._cache[cache_key] = outcome
        return outcome

    def _run(
        self,
        *,
        chain_pem: str,
        roots_pem: str,
        activation_epoch: int,
        domain: str,
    ) -> VerifyOutcome:
        self.invocations += 1
        try:
            chain_blocks = split_pem_blocks(chain_pem, label="deployed chain")
        except Exception as exc:
            return VerifyOutcome(
                ok=False,
                returncode=None,
                output="",
                argv=[],
                openssl_version=self._version,
                error=f"cannot split deployed chain PEM: {exc}",
            )

        leaf_block = chain_blocks[0]
        untrusted_pem = "".join(chain_blocks[1:])

        argv = [
            self.binary,
            "verify",
            # Never inherit the host's default trust store.
            "-no-CAfile",
            "-no-CApath",
        ]
        if self._no_castore:
            argv.append("-no-CAstore")
        argv.extend([
            "-CAfile",
            "roots.pem",
            "-attime",
            str(int(activation_epoch)),
            "-purpose",
            "sslserver",
            "-verify_hostname",
            domain,
        ])
        if untrusted_pem.strip():
            argv.extend(["-untrusted", "untrusted.pem"])
        argv.append("leaf.pem")

        env = {k: v for k, v in os.environ.items() if k not in _SCRUB_ENV}
        env["LANG"] = "C.UTF-8"
        env["LC_ALL"] = "C.UTF-8"

        try:
            with tempfile.TemporaryDirectory(prefix="chain-verify-") as tmp:
                with open(os.path.join(tmp, "chain.pem"), "w", encoding="utf-8") as fh:
                    fh.write(chain_pem)
                with open(os.path.join(tmp, "leaf.pem"), "w", encoding="utf-8") as fh:
                    fh.write(leaf_block)
                with open(os.path.join(tmp, "roots.pem"), "w", encoding="utf-8") as fh:
                    fh.write(roots_pem)
                if untrusted_pem.strip():
                    with open(os.path.join(tmp, "untrusted.pem"), "w", encoding="utf-8") as fh:
                        fh.write(untrusted_pem)

                proc = subprocess.run(
                    argv,
                    cwd=tmp,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout,
                    check=False,
                )
            output = ((proc.stdout or "") + (proc.stderr or "")).strip()
            return VerifyOutcome(
                ok=proc.returncode == 0,
                returncode=proc.returncode,
                output=output,
                argv=argv,
                openssl_version=self._version,
            )
        except subprocess.TimeoutExpired:
            return VerifyOutcome(
                ok=False,
                returncode=None,
                output="",
                argv=argv,
                openssl_version=self._version,
                timed_out=True,
                error=f"openssl verify timed out after {self.timeout:.0f}s",
            )
        except FileNotFoundError as exc:
            return VerifyOutcome(
                ok=False,
                returncode=None,
                output="",
                argv=argv,
                openssl_version=self._version,
                error=f"OpenSSL binary not found ({self.binary!r}): {exc}. "
                "Install openssl in the runtime image.",
            )
        except Exception as exc:  # pragma: no cover - defensive
            return VerifyOutcome(
                ok=False,
                returncode=None,
                output="",
                argv=argv,
                openssl_version=self._version,
                error=f"failed to run openssl verify: {exc}",
            )

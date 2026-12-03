"""Request orchestration: parse inputs, search chains, assemble the response."""

from __future__ import annotations

import os
import traceback
from typing import Any

from .certstore import (
    CertInfo,
    LinkGraph,
    PEMError,
    RequestInputError,
    format_utc,
    parse_activation_time,
    parse_certificate,
    parse_pem_bundle,
    normalize_domain,
    split_pem_blocks,
)
from .openssl_verify import OpenSSLVerifier
from .planner import GroupSpec, SearchResult, find_min_chain
from .schemas import PlanRequest


class APIError(Exception):
    def __init__(self, status_code: int, code: str, message: str,
                 details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.details = details or {}


def _cert_dto(cert: CertInfo, *, role: str, position: int | None = None,
              candidate_index: int | None = None) -> dict:
    return cert.to_dto(role=role, position=position, candidate_index=candidate_index)


def _group_plan_dto(
    group: GroupSpec,
    shared_cap: int,
    result: SearchResult,
    *,
    unconstrained: SearchResult | None = None,
) -> dict:
    """Build a GroupPlanDTO-style dict from a standalone group search."""
    # Best available chain size for this group: the capped optimum when found,
    # otherwise the uncapped optimum from diagnostics.
    best_size: int | None
    if result.found and result.size_bytes is not None:
        best_size = result.size_bytes
    elif unconstrained is not None and unconstrained.found and unconstrained.size_bytes is not None:
        best_size = unconstrained.size_bytes
    else:
        best_size = None
    base: dict[str, Any] = {
        "group": group.name,
        "limit_bytes": group.limit_bytes,
        "shared_limit_bytes": shared_cap,
        "within_shared_limit": best_size is not None and best_size <= shared_cap,
        "individually_configurable": result.found,
        "chain": None,
        "chain_der_bytes": None,
        "certificate_count": None,
        "selected_certificates": [],
        "verification": None,
        "unconstrained_min_chain_bytes": None,
        "searched_sequences": result.explored,
        "failure": None,
        "diagnostic_verification": None,
    }

    if result.found and result.chain_pem is not None and result.seq is not None:
        base["chain"] = result.chain_pem
        base["chain_der_bytes"] = result.size_bytes
        base["certificate_count"] = 1 + len(result.seq)
        outcome = result.outcomes.get(group.name)
        if outcome is not None:
            base["verification"] = outcome.to_dto()
        return base

    # ---- failure diagnostics ----
    diag_outcome = result.last_outcomes.get(group.name)
    if diag_outcome is not None:
        base["diagnostic_verification"] = diag_outcome.to_dto()

    if result.truncated:
        base["failure"] = {
            "code": "SEARCH_SPACE_TOO_LARGE",
            "message": (
                f"chain search for group {group.name!r} exceeded the state budget "
                f"({result.explored} sequences); reduce the candidate set"
            ),
        }
        return base

    if unconstrained is not None and unconstrained.found and unconstrained.size_bytes is not None:
        base["unconstrained_min_chain_bytes"] = unconstrained.size_bytes
        if unconstrained.size_bytes > group.limit_bytes:
            base["failure"] = {
                "code": "CHAIN_EXCEEDS_LIMIT",
                "message": (
                    f"group {group.name!r} can form an OpenSSL-verified chain, but its "
                    f"minimum DER size is {unconstrained.size_bytes} bytes which exceeds "
                    f"the group cap of {group.limit_bytes} bytes"
                ),
                "minimum_chain_bytes": unconstrained.size_bytes,
                "limit_bytes": group.limit_bytes,
            }
        else:
            # Should not happen: constrained search uses the same limit.
            base["failure"] = {
                "code": "NO_CHAIN_WITHIN_LIMIT",
                "message": f"no chain found for group {group.name!r} within {group.limit_bytes} bytes",
            }
        return base

    if unconstrained is not None and unconstrained.truncated:
        base["failure"] = {
            "code": "SEARCH_SPACE_TOO_LARGE",
            "message": f"unconstrained search for group {group.name!r} exceeded the state budget",
        }
        return base

    base["failure"] = {
        "code": "NO_VERIFIABLE_CHAIN",
        "message": (
            f"no ordered chain from the leaf through the supplied candidates passes "
            f"OpenSSL verification for group {group.name!r} with only its given roots "
            f"at the activation time/domain/purpose"
        ),
    }
    return base


def plan_chain(req: PlanRequest) -> dict[str, Any]:
    # ---------- scalar inputs ----------
    try:
        activation_dt = parse_activation_time(req.activation_time)
        domain = normalize_domain(req.domain)
    except RequestInputError as exc:
        raise APIError(400, "INVALID_REQUEST", str(exc)) from exc

    activation_epoch = int(activation_dt.timestamp())
    activation_echo = {
        "input": req.activation_time,
        "iso_utc": format_utc(activation_dt),
        "epoch_seconds": activation_epoch,
    }
    shared_cap = req.max_chain_bytes

    # ---------- leaf (exactly one certificate) ----------
    try:
        leaf_blocks = split_pem_blocks(req.leaf_certificate, label="leaf_certificate")
        if len(leaf_blocks) != 1:
            raise PEMError(
                f"leaf_certificate must contain exactly one PEM certificate "
                f"(found {len(leaf_blocks)})"
            )
        leaf = parse_certificate(leaf_blocks[0], label="leaf_certificate")
    except PEMError as exc:
        raise APIError(400, "INVALID_PEM", str(exc)) from exc

    # ---------- candidates (0..12, each element exactly one cert) ----------
    raw_candidates: list[CertInfo] = []
    for idx, pem_text in enumerate(req.intermediate_certificates):
        try:
            blocks = split_pem_blocks(
                pem_text, label=f"intermediate_certificates[{idx}]"
            )
            if len(blocks) != 1:
                raise PEMError(
                    f"intermediate_certificates[{idx}] must contain exactly one PEM "
                    f"certificate (found {len(blocks)}); put each candidate in its "
                    f"own list element"
                )
            raw_candidates.append(
                parse_certificate(blocks[0], label=f"intermediate_certificates[{idx}]")
            )
        except PEMError as exc:
            raise APIError(400, "INVALID_PEM", str(exc), {"candidate_index": idx}) from exc

    ignored: list[dict[str, Any]] = []
    usable: list[CertInfo] = []
    usable_origin: list[int] = []
    for orig_idx, cert in enumerate(raw_candidates):
        if cert.is_self_signed:
            ignored.append({
                "candidate_index": orig_idx,
                "subject": cert.subject_dn,
                "issuer": cert.issuer_dn,
                "sha256": cert.sha256,
                "der_bytes": cert.der_bytes,
                "reason": (
                    "self-signed certificate excluded: the deployed chain must not "
                    "append a self-signed root"
                ),
            })
        else:
            usable.append(cert)
            usable_origin.append(orig_idx)

    # ---------- terminal groups and their trust roots ----------
    groups: list[GroupSpec] = []
    group_root_subjects: dict[str, list[str]] = {}
    for gi, g_in in enumerate(req.groups):
        try:
            roots: list[CertInfo] = []
            for ri, root_pem in enumerate(g_in.trust_roots):
                roots.extend(
                    parse_pem_bundle(
                        root_pem,
                        label=f"groups[{gi}]({g_in.name}).trust_roots[{ri}]",
                    )
                )
        except PEMError as exc:
            raise APIError(
                400,
                "INVALID_PEM",
                f"group {g_in.name!r}: {exc}",
                {"group": g_in.name, "group_index": gi},
            ) from exc

        unique_roots: list[CertInfo] = []
        seen_root_sha: set[str] = set()
        for root in roots:
            if root.sha256 in seen_root_sha:
                continue
            seen_root_sha.add(root.sha256)
            unique_roots.append(root)
        if not unique_roots:
            raise APIError(
                400,
                "INVALID_PEM",
                f"group {g_in.name!r} has no usable trust roots",
                {"group": g_in.name},
            )

        limit = g_in.max_chain_bytes if g_in.max_chain_bytes is not None else shared_cap
        groups.append(GroupSpec(
            name=g_in.name,
            roots=unique_roots,
            roots_pem="".join(r.pem for r in unique_roots),
            limit_bytes=limit,
        ))
        group_root_subjects[g_in.name] = [r.subject_dn for r in unique_roots]

    # ---------- shared machinery ----------
    verifier = OpenSSLVerifier(binary=os.environ.get("OPENSSL_BIN", "openssl"))
    graph = LinkGraph()
    total_candidate_der = leaf.der_bytes + sum(c.der_bytes for c in usable)

    def cert_dtos_for_seq(seq: tuple[int, ...]) -> list[dict[str, Any]]:
        dtos = [_cert_dto(leaf, role="leaf", position=0)]
        for pos, cand_idx in enumerate(seq, start=1):
            cert = usable[cand_idx]
            dtos.append(_cert_dto(
                cert,
                role="intermediate",
                position=pos,
                candidate_index=usable_origin[cand_idx],
            ))
        return dtos

    def run_group_plan(group: GroupSpec) -> dict[str, Any]:
        result = find_min_chain(
            leaf=leaf,
            candidates=usable,
            graph=graph,
            verifier=verifier,
            groups=[group],
            limit_bytes=group.limit_bytes,
            activation_epoch=activation_epoch,
            domain=domain,
        )
        unconstrained: SearchResult | None = None
        if not result.found and not result.truncated:
            # Diagnose whether a chain exists at all when the byte cap is lifted.
            unconstrained = find_min_chain(
                leaf=leaf,
                candidates=usable,
                graph=graph,
                verifier=verifier,
                groups=[group],
                limit_bytes=total_candidate_der,
                activation_epoch=activation_epoch,
                domain=domain,
            )
        dto = _group_plan_dto(
            group,
            shared_cap,
            result,
            unconstrained=unconstrained,
        )
        if result.found and result.seq is not None:
            dto["selected_certificates"] = cert_dtos_for_seq(result.seq)
        elif unconstrained is not None and unconstrained.found and unconstrained.seq is not None:
            # Surface the smallest unconstrained chain's certificates for context.
            dto["selected_certificates"] = cert_dtos_for_seq(unconstrained.seq)
        return dto

    stats_base = {
        "candidates_total": len(raw_candidates),
        "candidates_usable": len(usable),
        "ignored_certificates": ignored,
        "openssl_invocations": verifier.invocations,
    }

    # ---------- common-chain search under the binding cap ----------
    common_cap = min([shared_cap, *[g.limit_bytes for g in groups]])
    common = find_min_chain(
        leaf=leaf,
        candidates=usable,
        graph=graph,
        verifier=verifier,
        groups=groups,
        limit_bytes=common_cap,
        activation_epoch=activation_epoch,
        domain=domain,
    )

    if common.truncated and not common.found:
        raise APIError(
            500,
            "SEARCH_SPACE_TOO_LARGE",
            f"common-chain search exceeded the state budget after "
            f"{common.explored} sequences; reduce the candidate set",
        )

    if common.found and common.seq is not None and common.chain_pem is not None:
        group_results = []
        for group in groups:
            outcome = common.outcomes[group.name]
            group_results.append({
                "group": group.name,
                "limit_bytes": group.limit_bytes,
                "trusted_root_subjects": group_root_subjects[group.name],
                "verification": outcome.to_dto(),
            })

        standalone = [run_group_plan(g) for g in groups]

        notes = [
            "Chain accepted by OpenSSL for every group using only that group's "
            "trust roots, at the activation instant, with purpose=sslserver "
            f"and hostname={domain!r}.",
            f"Byte accounting is the sum of DER lengths of the leaf and all "
            f"selected certificates; the binding cap is {common_cap} bytes.",
        ]
        if ignored:
            notes.append(
                f"{len(ignored)} self-signed candidate(s) excluded because the "
                "deployed chain must not contain a self-signed root."
            )
        if any(g.limit_bytes < shared_cap for g in groups):
            notes.append(
                "One or more groups define a tighter per-group cap; the common "
                "chain was sized against the minimum of all applicable caps."
            )

        return {
            "status": "common_chain_found",
            "domain": domain,
            "activation_time": activation_echo,
            "shared_limit_bytes": shared_cap,
            "cap_bytes": common_cap,
            "chain": common.chain_pem,
            "chain_der_bytes": common.size_bytes,
            "certificate_count": 1 + len(common.seq),
            "selected_certificates": cert_dtos_for_seq(common.seq),
            "group_results": group_results,
            "group_plans": [],
            "group_standalone_minimums": standalone,
            "search": {
                **stats_base,
                "common_sequences_explored": common.explored,
                "common_pushed": common.pushed,
                "common_truncated": common.truncated,
                "openssl_invocations": verifier.invocations,
            },
            "notes": notes,
        }

    # ---------- no common chain: answer per-group solvability ----------
    group_plans = [run_group_plan(g) for g in groups]
    notes = [
        "No single ordered chain within the binding cap passes OpenSSL "
        "verification for all groups simultaneously.",
        "group_plans reports whether each group can be configured on its own "
        "under its effective cap (and whether that also fits the shared cap).",
    ]
    if ignored:
        notes.append(
            f"{len(ignored)} self-signed candidate(s) excluded because the "
            "deployed chain must not contain a self-signed root."
        )

    return {
        "status": "no_common_chain",
        "domain": domain,
        "activation_time": activation_echo,
        "shared_limit_bytes": shared_cap,
        "cap_bytes": common_cap,
        "chain": None,
        "chain_der_bytes": None,
        "certificate_count": None,
        "selected_certificates": [],
        "group_results": [],
        "group_plans": group_plans,
        "group_standalone_minimums": [],
        "search": {
            **stats_base,
            "common_sequences_explored": common.explored,
            "common_pushed": common.pushed,
            "common_truncated": common.truncated,
            "openssl_invocations": verifier.invocations,
        },
        "notes": notes,
    }


def debug_traceback(exc: BaseException) -> str:
    return "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))

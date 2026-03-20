"""
Checkpoint C - boundary mapping tests (debug-first).

Purpose:
- Map where the current construction remains valid.
- Map where guarantees become conditional or weak.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Dict, Any

import secp256k1

from checkpoint_a_min_success import (  # noqa: E402
    build_case,
    cat_message,
    int_to_32,
    point_from_scalar,
    scalar_from_hash,
    scalar_mod_n,
    sha256,
)


def _xonly_to_compressed(xonly_hex: str) -> bytes:
    # Harness simplification: forces even-Y compressed form.
    # This is sufficient for this controlled setup but not a full BIP340 round-trip model.
    return b"\x02" + bytes.fromhex(xonly_hex)


def _verify_csfs_like(signature_hex: str, message32_hex: str, pubkey_xonly_hex: str) -> bool:
    verifier = secp256k1.PublicKey(_xonly_to_compressed(pubkey_xonly_hex), raw=True)
    return verifier.schnorr_verify(
        bytes.fromhex(message32_hex),
        bytes.fromhex(signature_hex),
        None,
        raw=True,
    )


def _build_signature_for_message(privkey_scalar_hex: str, message32_hex: str) -> str:
    sk = secp256k1.PrivateKey(bytes.fromhex(privkey_scalar_hex), raw=True)
    return sk.schnorr_sign(bytes.fromhex(message32_hex), None, raw=True).hex()


def _verify_extraction_relation(R_hex: str, P_hex: str, msg_hex: str, s_hex: str) -> Dict[str, Any]:
    R = bytes.fromhex(R_hex)
    P = bytes.fromhex(P_hex)
    m = bytes.fromhex(msg_hex)
    s = int.from_bytes(bytes.fromhex(s_hex), "big")
    e = scalar_from_hash(R + m + P)
    r = scalar_mod_n(s - e)
    R_recovered = point_from_scalar(r)
    return {
        "e_hex": int_to_32(e).hex(),
        "r_extracted_hex": int_to_32(r).hex(),
        "R_recovered_hex": R_recovered.hex(),
        "ok": R_recovered == R,
    }


def run_checkpoint_c() -> Dict[str, Any]:
    base = build_case()
    sig = base["witness_like"]["signature_hex"]
    msg = base["witness_like"]["message32_hex"]
    pub_x = base["witness_like"]["pubkey_xonly_hex"]
    s_hex = base["witness_like"]["revealed_s_hex"]
    R_hex = base["witness_like"]["R_compressed_hex"]
    P_hex = base["relation"]["P_compressed_hex"]

    # Boundary 1: message source can vary (same signature should fail on new message).
    tx_like_msg = sha256(b"tx_context:vin0:vout0:locktime0").hex()
    old_sig_on_tx_msg_ok = _verify_csfs_like(sig, tx_like_msg, pub_x)

    # If signer re-signs that tx-like message, verification passes:
    csfs_sk_int = scalar_from_hash(b"CSFS_CTV_DEVLING_DISCUSS:csfs_sk")
    csfs_sk_scalar_hex = int_to_32(csfs_sk_int).hex()
    new_sig_for_tx_msg = _build_signature_for_message(csfs_sk_scalar_hex, tx_like_msg)
    new_sig_on_tx_msg_ok = _verify_csfs_like(new_sig_for_tx_msg, tx_like_msg, pub_x)

    # Boundary 2: witness/layout order dependence (modeled expectation, not VM execution).
    expected_layout = ["signature", "message32", "pubkey_xonly", "s", "R"]
    swapped_layout = ["message32", "signature", "pubkey_xonly", "s", "R"]
    layout_ok = expected_layout == ["signature", "message32", "pubkey_xonly", "s", "R"]
    layout_swapped_ok = swapped_layout == ["signature", "message32", "pubkey_xonly", "s", "R"]

    # Boundary 3: alternative satisfying assignments if R is not pre-committed.
    r2 = scalar_from_hash(b"CSFS_CTV_DEVLING_DISCUSS:alternate_r2")
    R2 = point_from_scalar(r2)
    e2 = scalar_from_hash(R2 + bytes.fromhex(msg) + bytes.fromhex(P_hex))
    s2 = scalar_mod_n(r2 + e2)
    alt_relation = _verify_extraction_relation(R2.hex(), P_hex, msg, int_to_32(s2).hex())

    base_relation = _verify_extraction_relation(R_hex, P_hex, msg, s_hex)
    alternative_assignment_exists = base_relation["ok"] and alt_relation["ok"] and (R_hex != R2.hex())

    return {
        "boundary_1_message_source": {
            "original_message_hex": msg,
            "tx_like_message_hex": tx_like_msg,
            "old_sig_on_new_message_ok": old_sig_on_tx_msg_ok,
            "new_sig_on_new_message_ok": new_sig_on_tx_msg_ok,
            "interpretation": (
                "CSFS verifies explicit message bytes; source authenticity is not intrinsic. "
                "A new message requires a matching new signature."
            ),
        },
        "boundary_2_layout_dependence": {
            "boundary_type": "modeled_structural_expectation",
            "expected_layout": expected_layout,
            "swapped_layout": swapped_layout,
            "expected_layout_ok": layout_ok,
            "swapped_layout_ok": layout_swapped_ok,
            "interpretation": "Execution is stack/layout-sensitive; ordering is part of semantics.",
        },
        "boundary_3_alternative_assignments": {
            "base_R_hex": R_hex,
            "alt_R_hex": R2.hex(),
            "base_relation_ok": base_relation["ok"],
            "alt_relation_ok": alt_relation["ok"],
            "alternative_assignment_exists": alternative_assignment_exists,
            "interpretation": (
                "If R is not uniquely pre-committed by script design, multiple valid tuples may exist."
            ),
        },
        "checks": {
            "C1_old_sig_fails_on_new_message": not old_sig_on_tx_msg_ok,
            "C2_new_sig_passes_on_new_message": new_sig_on_tx_msg_ok,
            "C3_layout_swapped_rejected_by_expectation": not layout_swapped_ok,
            "C4_alternative_assignment_detected": alternative_assignment_exists,
        },
    }


def print_debug(report: Dict[str, Any]) -> None:
    print("[C0] Checkpoint C boundary mapping")

    b1 = report["boundary_1_message_source"]
    print("[C1] Message-source boundary")
    print("     old_sig_on_new_message_ok =", b1["old_sig_on_new_message_ok"])
    print("     new_sig_on_new_message_ok =", b1["new_sig_on_new_message_ok"])

    b2 = report["boundary_2_layout_dependence"]
    print("[C2] Layout boundary")
    print("     expected_layout_ok =", b2["expected_layout_ok"])
    print("     swapped_layout_ok =", b2["swapped_layout_ok"])

    b3 = report["boundary_3_alternative_assignments"]
    print("[C3] Alternative satisfying assignment boundary")
    print("     base_relation_ok =", b3["base_relation_ok"])
    print("     alt_relation_ok =", b3["alt_relation_ok"])
    print("     alternative_assignment_exists =", b3["alternative_assignment_exists"])
    print("     base_R_hex =", b3["base_R_hex"])
    print("     alt_R_hex =", b3["alt_R_hex"])

    print("[C4] PASS summary")
    for k, v in report["checks"].items():
        print(f"     {k} = {v}")

    print("[C5] What this DOES NOT prove")
    print("     - It does not model full mempool/consensus execution.")
    print("     - It does not quantify economic/security impact of alternative assignments.")


def write_outputs(report: Dict[str, Any]) -> None:
    out_dir = Path(__file__).resolve().parent.parent / "outputs"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "checkpoint_c_boundary_report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    (out_dir / "checkpoint_c_boundary_notes.txt").write_text(
        "Checkpoint C boundary mapping artifact.\n"
        "Interpret terminal output first, then use this as secondary evidence.\n",
        encoding="utf-8",
    )
    print("[C6] outputs written:", out_dir)


def main() -> None:
    parser = argparse.ArgumentParser(description="Checkpoint C boundary mapping")
    parser.add_argument("--write-outputs", action="store_true", help="Write JSON/TXT artifacts into ../outputs")
    args = parser.parse_args()

    report = run_checkpoint_c()
    print_debug(report)
    if args.write_outputs:
        write_outputs(report)


if __name__ == "__main__":
    main()

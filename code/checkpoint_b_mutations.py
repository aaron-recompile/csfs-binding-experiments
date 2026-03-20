"""
Checkpoint B - mutation sensitivity tests (debug-first).

Goal:
- Show the baseline relation passes.
- Show targeted mutations fail.
- Support the claim: binding is structurally enforced by execution constraints.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Dict, Any

import secp256k1

from checkpoint_a_min_success import (  # noqa: E402
    N,
    build_case,
    cat_message,
    int_to_32,
    point_from_scalar,
    scalar_from_hash,
    scalar_mod_n,
    sha256,
)


def _flip_first_byte(hex_str: str) -> str:
    b = bytearray.fromhex(hex_str)
    b[0] ^= 0x01
    return bytes(b).hex()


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


def _verify_extraction_relation(
    *,
    R_compressed_hex: str,
    P_compressed_hex: str,
    message32_hex: str,
    s_revealed_hex: str,
) -> Dict[str, Any]:
    R_comp = bytes.fromhex(R_compressed_hex)
    P_comp = bytes.fromhex(P_compressed_hex)
    msg32 = bytes.fromhex(message32_hex)
    s = int.from_bytes(bytes.fromhex(s_revealed_hex), "big")

    e = scalar_from_hash(R_comp + msg32 + P_comp)
    extracted_r = scalar_mod_n(s - e)
    R_recovered = point_from_scalar(extracted_r)
    extraction_ok = R_recovered == R_comp
    return {
        "e_hex": int_to_32(e).hex(),
        "extracted_r_hex": int_to_32(extracted_r).hex(),
        "R_recovered_compressed_hex": R_recovered.hex(),
        "extraction_ok": extraction_ok,
    }


def run_checkpoint_b() -> Dict[str, Any]:
    base = build_case()
    sig = base["witness_like"]["signature_hex"]
    msg32 = base["witness_like"]["message32_hex"]
    pub_xonly = base["witness_like"]["pubkey_xonly_hex"]
    s_hex = base["witness_like"]["revealed_s_hex"]
    R_hex = base["witness_like"]["R_compressed_hex"]
    P_hex = base["relation"]["P_compressed_hex"]

    baseline_csfs_ok = _verify_csfs_like(sig, msg32, pub_xonly)
    baseline_relation = _verify_extraction_relation(
        R_compressed_hex=R_hex,
        P_compressed_hex=P_hex,
        message32_hex=msg32,
        s_revealed_hex=s_hex,
    )

    # Mutation 1: change s slightly.
    s_int = int.from_bytes(bytes.fromhex(s_hex), "big")
    s_mut_hex = int_to_32((s_int + 1) % N).hex()
    mut_s_relation = _verify_extraction_relation(
        R_compressed_hex=R_hex,
        P_compressed_hex=P_hex,
        message32_hex=msg32,
        s_revealed_hex=s_mut_hex,
    )

    # Mutation 2: change committed R.
    R_mut_hex = _flip_first_byte(R_hex)
    mut_R_relation = _verify_extraction_relation(
        R_compressed_hex=R_mut_hex,
        P_compressed_hex=P_hex,
        message32_hex=msg32,
        s_revealed_hex=s_hex,
    )

    # Mutation 3: change message construction (swap CAT order).
    part_a = bytes.fromhex(base["inputs"]["part_a_hex"])
    part_b = bytes.fromhex(base["inputs"]["part_b_hex"])
    msg_swapped = sha256(cat_message(part_b, part_a)).hex()
    mut_msg_csfs_ok = _verify_csfs_like(sig, msg_swapped, pub_xonly)
    mut_msg_relation = _verify_extraction_relation(
        R_compressed_hex=R_hex,
        P_compressed_hex=P_hex,
        message32_hex=msg_swapped,
        s_revealed_hex=s_hex,
    )

    mutation_matrix = {
        "baseline": {
            "csfs_verify_ok": baseline_csfs_ok,
            "relation_extraction_ok": baseline_relation["extraction_ok"],
            "expected": "PASS",
        },
        "mutate_s_plus_1": {
            "s_original_hex": s_hex,
            "s_mutated_hex": s_mut_hex,
            "relation_extraction_ok": mut_s_relation["extraction_ok"],
            "expected": "FAIL",
        },
        "mutate_R_flip_first_byte": {
            "R_original_hex": R_hex,
            "R_mutated_hex": R_mut_hex,
            "relation_extraction_ok": mut_R_relation["extraction_ok"],
            "expected": "FAIL",
        },
        "mutate_message_swap_cat_order": {
            "message_original_hex": msg32,
            "message_mutated_hex": msg_swapped,
            "csfs_verify_ok_with_old_sig": mut_msg_csfs_ok,
            "relation_extraction_ok": mut_msg_relation["extraction_ok"],
            "expected": "FAIL",
        },
        "checks": {
            "B1_baseline_passes": baseline_csfs_ok and baseline_relation["extraction_ok"],
            "B2_mutate_s_fails": not mut_s_relation["extraction_ok"],
            "B3_mutate_R_fails": not mut_R_relation["extraction_ok"],
            "B4_mutate_message_fails": (not mut_msg_csfs_ok) and (not mut_msg_relation["extraction_ok"]),
        },
    }
    mutation_matrix["checks"]["B5_structural_binding_supported"] = (
        mutation_matrix["checks"]["B1_baseline_passes"]
        and mutation_matrix["checks"]["B2_mutate_s_fails"]
        and mutation_matrix["checks"]["B3_mutate_R_fails"]
        and mutation_matrix["checks"]["B4_mutate_message_fails"]
    )
    return mutation_matrix


def print_debug(matrix: Dict[str, Any]) -> None:
    print("[B0] Checkpoint B mutation sensitivity")

    print("[B1] Baseline")
    print("     csfs_verify_ok =", matrix["baseline"]["csfs_verify_ok"])
    print("     relation_extraction_ok =", matrix["baseline"]["relation_extraction_ok"])

    print("[B2] mutate_s_plus_1")
    print("     s_original_hex =", matrix["mutate_s_plus_1"]["s_original_hex"])
    print("     s_mutated_hex =", matrix["mutate_s_plus_1"]["s_mutated_hex"])
    print("     relation_extraction_ok =", matrix["mutate_s_plus_1"]["relation_extraction_ok"])

    print("[B3] mutate_R_flip_first_byte")
    print("     R_original_hex =", matrix["mutate_R_flip_first_byte"]["R_original_hex"])
    print("     R_mutated_hex =", matrix["mutate_R_flip_first_byte"]["R_mutated_hex"])
    print("     relation_extraction_ok =", matrix["mutate_R_flip_first_byte"]["relation_extraction_ok"])

    print("[B4] mutate_message_swap_cat_order")
    print("     message_original_hex =", matrix["mutate_message_swap_cat_order"]["message_original_hex"])
    print("     message_mutated_hex =", matrix["mutate_message_swap_cat_order"]["message_mutated_hex"])
    print("     csfs_verify_ok_with_old_sig =", matrix["mutate_message_swap_cat_order"]["csfs_verify_ok_with_old_sig"])
    print("     relation_extraction_ok =", matrix["mutate_message_swap_cat_order"]["relation_extraction_ok"])

    print("[B5] PASS summary")
    print("     B1_baseline_passes =", matrix["checks"]["B1_baseline_passes"])
    print("     B2_mutate_s_fails =", matrix["checks"]["B2_mutate_s_fails"])
    print("     B3_mutate_R_fails =", matrix["checks"]["B3_mutate_R_fails"])
    print("     B4_mutate_message_fails =", matrix["checks"]["B4_mutate_message_fails"])
    print("     B5_structural_binding_supported =", matrix["checks"]["B5_structural_binding_supported"])

    print("[B6] What this DOES NOT prove")
    print("     - It does not prove full adaptor-signature equivalence.")
    print("     - It does not yet provide full on-chain interpreter validation.")


def write_outputs(matrix: Dict[str, Any]) -> None:
    out_dir = Path(__file__).resolve().parent.parent / "outputs"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "checkpoint_b_mutation_matrix.json").write_text(
        json.dumps(matrix, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    (out_dir / "checkpoint_b_mutation_notes.txt").write_text(
        "Checkpoint B mutation matrix artifact.\n"
        "Interpret terminal output first, then use this as secondary evidence.\n",
        encoding="utf-8",
    )
    print("[B7] outputs written:", out_dir)


def main() -> None:
    parser = argparse.ArgumentParser(description="Checkpoint B mutation sensitivity")
    parser.add_argument(
        "--write-outputs",
        action="store_true",
        help="Write JSON/TXT artifacts into ../outputs",
    )
    args = parser.parse_args()

    matrix = run_checkpoint_b()
    print_debug(matrix)
    if args.write_outputs:
        write_outputs(matrix)


if __name__ == "__main__":
    main()

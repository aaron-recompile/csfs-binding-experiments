"""
Checkpoint A - minimal success path (debug-first).

Goal:
- Demonstrate an adaptor-like reveal/extract relation in a concrete, runnable form.
- Keep CSFS/CAT context explicit:
  - message source is built from two parts (CAT-like concatenation),
  - signature verification uses stack-style explicit message (CSFS-like).

Important limitation:
- This script is an off-chain research harness (not a full on-chain script interpreter).
- It demonstrates a structured relation and extraction path, not formal equivalence
  to cryptographic adaptor signatures.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Dict, Any

import secp256k1


# secp256k1 group order n
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def int_to_32(x: int) -> bytes:
    return x.to_bytes(32, "big")


def scalar_mod_n(x: int) -> int:
    return x % N


def scalar_from_hash(data: bytes) -> int:
    v = int.from_bytes(sha256(data), "big") % N
    return v if v != 0 else 1


def point_from_scalar(sk_int: int) -> bytes:
    sk_bytes = int_to_32(sk_int)
    pk = secp256k1.PrivateKey(sk_bytes, raw=True)
    return pk.pubkey.serialize(compressed=True)


def xonly_from_compressed(pubkey33: bytes) -> bytes:
    # Harness simplification:
    # we keep x-only extraction minimal for experiment readability.
    # This is not a full BIP340 pubkey-normalization model.
    return pubkey33[1:33]


def cat_message(part_a: bytes, part_b: bytes) -> bytes:
    # CAT-like construction: message fragments concatenated in execution order.
    return part_a + part_b


def build_case() -> Dict[str, Any]:
    # Fixed deterministic seeds for reproducibility.
    r = scalar_from_hash(b"CSFS_CTV_DEVLING_DISCUSS:r")
    csfs_sk = scalar_from_hash(b"CSFS_CTV_DEVLING_DISCUSS:csfs_sk")

    R_comp = point_from_scalar(r)
    P_comp = point_from_scalar(csfs_sk)

    part_a = b"binding:"
    part_b = b"csfs+cat:checkpoint-a"
    cat_msg = cat_message(part_a, part_b)
    msg32 = sha256(cat_msg)

    # Challenge used in the reveal/extract relation.
    e = scalar_from_hash(R_comp + msg32 + P_comp)
    s = scalar_mod_n(r + e)  # revealed scalar/value

    extracted_r = scalar_mod_n(s - e)
    recovered_R_comp = point_from_scalar(extracted_r)
    extraction_ok = recovered_R_comp == R_comp

    # CSFS-like signature verification over explicit stack message.
    csfs_sk_b = int_to_32(csfs_sk)
    signer = secp256k1.PrivateKey(csfs_sk_b, raw=True)
    sig = signer.schnorr_sign(msg32, None, raw=True)
    verifier = secp256k1.PublicKey(P_comp, raw=True)
    csfs_verify_ok = verifier.schnorr_verify(msg32, sig, None, raw=True)

    witness_like = {
        "signature_hex": sig.hex(),
        "message32_hex": msg32.hex(),
        "pubkey_xonly_hex": xonly_from_compressed(P_comp).hex(),
        "revealed_s_hex": int_to_32(s).hex(),
        "R_compressed_hex": R_comp.hex(),
    }

    return {
        "inputs": {
            "part_a_hex": part_a.hex(),
            "part_b_hex": part_b.hex(),
            "cat_message_hex": cat_msg.hex(),
            "message32_hex": msg32.hex(),
        },
        "relation": {
            "r_hex": int_to_32(r).hex(),
            "R_compressed_hex": R_comp.hex(),
            "P_compressed_hex": P_comp.hex(),
            "e_hex": int_to_32(e).hex(),
            "s_revealed_hex": int_to_32(s).hex(),
            "extracted_r_hex": int_to_32(extracted_r).hex(),
            "R_recovered_compressed_hex": recovered_R_comp.hex(),
            "extraction_ok": extraction_ok,
        },
        "csfs_like": {
            "signature_hex": sig.hex(),
            "verify_ok": csfs_verify_ok,
        },
        "witness_like": witness_like,
        "checks": {
            "A1_csfs_verify_ok": csfs_verify_ok,
            "A2_extraction_ok": extraction_ok,
            "A3_success_path": csfs_verify_ok and extraction_ok,
        },
        "limits": [
            "This run is an execution-structure demonstration, not a proof of full adaptor-signature equivalence.",
            "No on-chain interpreter execution is performed in this checkpoint.",
        ],
    }


def print_debug(case: Dict[str, Any]) -> None:
    print("[A0] Checkpoint A minimal success path")
    print("[A1] CAT-like message construction")
    print("     part_a_hex =", case["inputs"]["part_a_hex"])
    print("     part_b_hex =", case["inputs"]["part_b_hex"])
    print("     cat_message_hex =", case["inputs"]["cat_message_hex"])
    print("     message32_hex =", case["inputs"]["message32_hex"])

    print("[A2] Structured reveal/extract relation")
    print("     R_compressed_hex =", case["relation"]["R_compressed_hex"])
    print("     e_hex =", case["relation"]["e_hex"])
    print("     revealed_s_hex =", case["relation"]["s_revealed_hex"])
    print("     extracted_r_hex =", case["relation"]["extracted_r_hex"])
    print("     R_recovered_compressed_hex =", case["relation"]["R_recovered_compressed_hex"])
    print("     extraction_ok =", case["relation"]["extraction_ok"])

    print("[A3] CSFS-like explicit-message signature check")
    print("     signature_hex =", case["csfs_like"]["signature_hex"])
    print("     verify_ok =", case["csfs_like"]["verify_ok"])

    print("[A4] Witness-like breakdown")
    print("     signature_hex =", case["witness_like"]["signature_hex"])
    print("     message32_hex =", case["witness_like"]["message32_hex"])
    print("     pubkey_xonly_hex =", case["witness_like"]["pubkey_xonly_hex"])
    print("     revealed_s_hex =", case["witness_like"]["revealed_s_hex"])
    print("     R_compressed_hex =", case["witness_like"]["R_compressed_hex"])

    print("[A5] PASS summary")
    print("     A1_csfs_verify_ok =", case["checks"]["A1_csfs_verify_ok"])
    print("     A2_extraction_ok =", case["checks"]["A2_extraction_ok"])
    print("     A3_success_path =", case["checks"]["A3_success_path"])

    print("[A6] What this DOES NOT prove")
    for item in case["limits"]:
        print("     -", item)


def write_outputs(case: Dict[str, Any]) -> None:
    out_dir = Path(__file__).resolve().parent.parent / "outputs"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "checkpoint_a_success_trace.json").write_text(
        json.dumps(case, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    (out_dir / "checkpoint_a_success_notes.txt").write_text(
        "Checkpoint A success path artifact.\n"
        "Use this only after terminal-level interpretation.\n",
        encoding="utf-8",
    )
    print("[A7] outputs written:", out_dir)


def main() -> None:
    parser = argparse.ArgumentParser(description="Checkpoint A minimal success path")
    parser.add_argument(
        "--write-outputs",
        action="store_true",
        help="Write JSON/TXT artifacts into ../outputs",
    )
    args = parser.parse_args()

    case = build_case()
    print_debug(case)
    if args.write_outputs:
        write_outputs(case)


if __name__ == "__main__":
    main()

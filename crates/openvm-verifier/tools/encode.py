"""Encode OpenVM v2.1 SDK JSON as canonical verifyOpenVmV1(bytes,bytes) calldata."""
import argparse
import json
from pathlib import Path

P = 2_013_265_921
SELECTOR = bytes.fromhex("168e92e0")


def digest_limbs(commit):
    if len(commit) != 66 or not commit.startswith("0x"):
        raise ValueError("expected 32-byte SDK commitment")
    x = int(commit, 16)
    result = bytearray()
    for _ in range(8):
        x, limb = divmod(x, P)
        result.extend(limb.to_bytes(4, "big"))
    if x:
        raise ValueError("noncanonical commitment")
    return result


def encode_baseline(baseline):
    if (baseline["memory_dimensions"] != {"addr_space_height": 3, "address_height": 26}
            or baseline["num_user_pvs"] != 32 or baseline["expected_def_hook_commit"] is not None):
        raise ValueError("unsupported V1 profile")
    pc = baseline["initial_pc"]
    if not 0 <= pc < P:
        raise ValueError("noncanonical SDK program counter")
    # SDK commitments use base-p digits; the scalar PC alone uses MontyField31 Serde.
    out = digest_limbs(baseline["program_commit"]) + digest_limbs(baseline["initial_state"])
    out.extend((pc * pow(1 << 32, -1, P) % P).to_bytes(4, "big"))
    for name in ("app_vk_commit", "leaf_vk_commit", "internal_for_leaf_vk_commit",
                 "internal_recursive_vk_commit"):
        for part in ("cached_commit", "vk_pre_hash"):
            out.extend(digest_limbs(baseline[name][part]))
    return bytes(out)


def dynamic(value):
    return len(value).to_bytes(32, "big") + value + bytes(-len(value) % 32)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("proof", type=Path)
    parser.add_argument("output", type=Path, help="binary calldata output")
    args = parser.parse_args()
    baseline = encode_baseline(json.loads(args.baseline.read_bytes()))
    proof = json.loads(args.proof.read_bytes())
    if proof["version"] != "v2.1" or proof["deferral_merkle_proofs"] is not None:
        raise ValueError("unsupported proof format")
    raw = bytes.fromhex(proof["proof"]) + bytes.fromhex(proof["user_pvs_proof"]) + b"\x00"
    if len(raw) > 512 * 1024:
        raise ValueError("proof exceeds V1 size limit")
    first = dynamic(baseline)
    args.output.write_bytes(SELECTOR + (64).to_bytes(32, "big")
                            + (64 + len(first)).to_bytes(32, "big") + first + dynamic(raw))


if __name__ == "__main__":
    main()

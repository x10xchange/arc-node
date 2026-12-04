# OpenVM V1 verification on a private Arc chain

This fork adds a CPU precompile that verifies an OpenVM v2.1 internal-recursive STARK and returns the 32 bytes the guest committed. A settlement contract can use those bytes as its journal digest. The verifier uses the native BabyBear/Poseidon2 STARK path. The key and program profile are part of consensus. This implementation is a prototype for review by Circle.

## Activation and purity

Use this fork's execution client on every node of a private network. Set `config.openVmV1Time` to a Unix timestamp in a custom genesis file. Zero activates at genesis. For example, this produces a local genesis using the upstream localdev chain ID.

```sh
jq '.config.openVmV1Time = 0' assets/localdev/genesis.json > /tmp/arc-openvm-genesis.json
cargo build --locked -p arc-node-execution --bin arc-node-execution
```

All bundled schedules leave V1 disabled. Upstream overrides genesis hardforks for the public network IDs. The proposed private-network address is `0x1800000000000000000000000000000000000007`, one of the reserved addresses in Circle's v0.9.0 genesis.

The registered callback passes only input bytes, remaining gas and the state-gas reservoir to the verifier. The verifier returns the reservoir intact, uses zero state gas and has no EVM database, caller, block, clock, log, subcall or network access. A node can precompute the verdict as soon as it knows the exact calldata and active profile. The EVM call still consumes its specified gas and must resolve before its caller branches or changes settlement state. The fork executes synchronously. A scheduler could run independent verification work in parallel and join at that point.

## Versioning and upgrades

A settlement contract selects its verifier by **chain, precompile address and four-byte selector**. On this fork, `verifyOpenVmV1(bytes,bytes)` selects Arc profile V1. The profile fixes the proof encoding and its limits, the embedded recursive key, the proof-system parameters and transcript, the rules for accepting a proof, and the meaning of the 32 returned bytes. OpenVM's `v2.1` identifies the upstream software used to implement this profile. The SDK's JSON version label is checked by the off-chain encoder. The selector is present in the bytes that the EVM actually executes.

We propose the following upgrade rules for Circle.

- A change to the recursive key, proof format, security parameters, or accepted statements gets a new selector at the same address, for example `verifyOpenVmV2(bytes,bytes)`. Assign a collision-free selector and activate it through its own Arc hardfork. Each selector dispatches directly to its own verifier. An unknown or inactive selector at the active precompile reverts.
- Existing callers keep invoking V1 when V2 activates. A settlement contract that migrates explicitly authorizes the new selector and its approved application baseline at a defined batch boundary. The relayer supplies the proof. The contract selects the authorized combination. A guest upgrade that still fits V1 can keep its selector. Extended authorizes the new application baseline and any changes to how its contract interprets the journal.
- An implementation optimization can retain the profile if it preserves consensus-visible behavior. Gas repricing and emergency retirement of an unsound profile require explicit Arc fork rules. Historical replay uses the rules active at the original block. The version dispatch uses compiled code and fork activation, with zero EVM storage reads or writes.

## Contract and wire format

```solidity
function verifyOpenVmV1(bytes calldata baseline, bytes calldata proof)
    external pure returns (bytes32 publicOutput);
```

The selector is `0x168e92e0`. Offsets, lengths and padding must be canonical ABI. The 324-byte baseline contains 81 big-endian u32 BabyBear elements, each strictly below 2,013,265,921. Digests contain eight limbs in native order.

| Baseline component | Number of limbs |
| --- | ---: |
| Program commitment | 8 |
| Initial memory root | 8 |
| Initial PC | 1 |
| Application, leaf, internal-for-leaf, then internal-recursive VK commitments | 16 each, cached commitment followed by VK pre-hash |

The profile fixes memory dimensions to (3, 26), the number of public values to 32 and deferrals to disabled. The raw proof is the concatenation of the SDK envelope's decoded `proof` and `user_pvs_proof` bytes followed by a single zero byte. The input limit is 524,288 proof bytes. The precompile decodes against the embedded multi-STARK VK and fixed shape limits, verifies the recursive STARK and its public values, then checks that all 32 output field elements fit in bytes. Invalid calls revert. Insufficient gas halts with out-of-gas.

The caller must authorize the **entire baseline**. Use the Solidity library with a trusted `keccak256(baseline)` from application configuration. It checks this hash, issues a `STATICCALL`, and requires success with exactly 32 return bytes. The settlement application must interpret the authenticated digest, including its domain, previous root, batch identity and withdrawal effects, before updating its own storage. [Solidity library](../contracts/src/openvm/OpenVmV1.sol)

## Pins and verifying key

The base is Circle v0.9.0 at `69280c041718ae59a638fb4dd5744e70a12cf5b0`. OpenVM is pinned to `05f3b73e7294fbb6d38155abafc98f1fe2bcfb73` and stark-backend to `a6b4761ad9a098f3a166740d22ad60b96400cd65` in Cargo.lock. Build with the repository's Rust 1.95.0 toolchain. The Arc and OpenVM lockfiles use the same zstd-sys 2.1.2. This fork retains that version.

The embedded 91,090-byte `crates/openvm-verifier/keys/v2.1-internal.vk` has SHA-256 `f0466ad79c4095f457cdae30783b434187a678f1497f58ad699594ed555dc484`. Only this compiled-in key is deserialized with bitcode. The SDK's key-generation code uses the default aggregation parameters and exports the recursive key with `cargo openvm setup`. An independent rebuild and hash comparison belong in the activation review. [Key generation](https://github.com/openvm-org/openvm/blob/05f3b73e7294fbb6d38155abafc98f1fe2bcfb73/crates/cli/src/commands/setup.rs#L56-L75) · [Bounded raw decoder](https://github.com/openvm-org/openvm/blob/05f3b73e7294fbb6d38155abafc98f1fe2bcfb73/crates/verify/src/codec.rs#L38-L66) · [Native verification](https://github.com/openvm-org/openvm/blob/05f3b73e7294fbb6d38155abafc98f1fe2bcfb73/crates/verify/src/lib.rs#L53-L65)

## Reproduce locally

Run from the fork root with the normal Arc native build dependencies, including libclang and protoc. The checked-in synthetic vector exercises a deterministic Rust settlement benchmark and contains the encoded baseline and proof. Its verified journal is `c4a9f13f6692e407cb10c1e20ac00b8c8623c5665aeb8004664ed3170e112112`.

```sh
cargo test --locked -p arc-openvm-verifier -p arc-precompiles -p arc-execution-config -p arc-evm --lib
cargo test --locked -p arc-evm --lib openvm_solidity_staticcall -- --nocapture
cargo run --locked -p arc-precompiles --example verify_openvm -- crates/openvm-verifier/tests/vectors/synthetic.call
```

To verify a different v2.1 SDK artifact, convert the application baseline and proof into binary calldata. Supply the **independently approved** baseline hash and expected journal to exercise the full Solidity call on an in-memory Arc EVM.

```sh
python3 crates/openvm-verifier/tools/encode.py app.baseline.json proof.stark.json /tmp/proof.call
cargo run --locked -p arc-precompiles --example verify_openvm -- /tmp/proof.call
OPENVM_CALLDATA=/tmp/proof.call OPENVM_BASELINE_HASH="$APPROVED_HASH" OPENVM_EXPECTED_OUTPUT="$EXPECTED_DIGEST" \
  cargo test --locked -p arc-evm --lib openvm_external_vector -- --ignored --nocapture
```

The EVM test initializes the Solidity caller's baseline hash in slot zero, as its constructor would. The caller is compiled with solc 0.8.37+commit.f401782d. Rebuild its test bytecode with the following commands.

```sh
solc --optimize --evm-version prague --metadata-hash none --bin-runtime --overwrite \
  -o /tmp/arc-openvm-contracts contracts/test/openvm/SyntheticCaller.sol
xxd -r -p /tmp/arc-openvm-contracts/SyntheticCaller.bin-runtime | cmp - crates/openvm-verifier/tests/vectors/caller.evm
```

## Local execution results and remaining work

| Fixture | Raw proof bytes | Transaction calldata bytes | Precompile gas | Solidity transaction gas |
| --- | ---: | ---: | ---: | ---: |
| Included synthetic settlement | 267,287 | 267,780 | 3,069,148 | 10,360,800 |
| External 1,800-operation settlement | 315,335 | 315,844 | 3,261,340 | 12,278,110 |

These transactions executed in the fork's in-memory localdev EVM with V1 enabled. The test checked the Solidity return against the expected journal. The external fixture's digest is `63a2aac85471a5970ed178b01d5236ce5f9724a80802003cc4760cf801404b62`. The transaction figure includes calldata and the caller's checks. Both cases use the provisional schedule of 2,000,000 gas plus 4 gas per raw proof byte, charged ahead of verification. The existing Arc early-revert penalty covers malformed ABI. The locked node's default pool limit is 131,072 bytes per transaction. Both fixtures exceed it. Real delivery requires a supported larger envelope or staged proof chunks reconstructed by a contract before the final call. Staging adds gas and transactions. [Pool limit](https://github.com/circlefin/arc-reth/blob/1a64a72409b22f69212db182659f9af44202c08f/crates/transaction-pool/src/validate/constants.rs)

Before public activation, Circle would need to assign an address and fork schedule, calibrate worst-case CPU and memory on validator hardware, review all malformed-input paths for bounded work and panic freedom, and reproduce the key and test vectors across supported architectures. Protocol assessment of the pinned OpenVM profile and the settlement program is a separate security review. Passing these integration tests establishes the behavior of this implementation on the exercised inputs.

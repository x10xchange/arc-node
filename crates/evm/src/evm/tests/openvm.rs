// SPDX-License-Identifier: Apache-2.0
use super::*;
use alloy_primitives::TxKind;

const CALL: &[u8] = include_bytes!("../../../../openvm-verifier/tests/vectors/synthetic.call");
const CALLER: &[u8] = include_bytes!("../../../../openvm-verifier/tests/vectors/caller.evm");
const SYNTHETIC_BASELINE: B256 =
    alloy_primitives::b256!("439021375f6ea041715d50028314e972d06d46df1e4d2027114fb09b9a3b4906");
const SYNTHETIC_OUTPUT: B256 =
    alloy_primitives::b256!("c4a9f13f6692e407cb10c1e20ac00b8c8623c5665aeb8004664ed3170e112112");

/// Execute the Solidity STATICCALL in the localdev EVM with an application-approved baseline.
fn replay(call: &[u8], baseline_hash: B256, active: bool) -> (Option<B256>, u64) {
    let mut genesis = LOCAL_DEV.genesis().clone();
    if active {
        genesis
            .config
            .extra_fields
            .insert_value("openVmV1Time".into(), 0)
            .expect("timestamp");
    }
    let chain = Arc::new(ArcChainSpec::from(genesis));
    let mut db = create_db(&[(ADDRESS_A, 1_000_000_000)]);
    let code = Bytecode::new_raw(Bytes::from_static(CALLER));
    db.insert_account_info(
        ADDRESS_B,
        revm::state::AccountInfo {
            code_hash: code.hash_slow(),
            code: Some(code),
            ..Default::default()
        },
    );
    db.insert_account_storage(ADDRESS_B, U256::ZERO, U256::from_be_bytes(baseline_hash.0))
        .expect("in-memory contract storage");
    let mut evm = create_arc_evm(chain.clone(), db);
    let result = evm
        .transact_one(TxEnv {
            caller: ADDRESS_A,
            kind: TxKind::Call(ADDRESS_B),
            data: Bytes::copy_from_slice(call),
            gas_limit: 16_000_000,
            gas_price: 0,
            chain_id: Some(chain.chain_id()),
            ..Default::default()
        })
        .expect("in-memory Arc transaction");
    let output = result
        .is_success()
        .then(|| B256::from_slice(result.output().expect("journal").as_ref()));
    (output, result.tx_gas_used())
}

#[test]
fn openvm_solidity_staticcall_checks_activation_and_public_output() {
    let (output, gas) = replay(CALL, SYNTHETIC_BASELINE, true);
    assert_eq!(output, Some(SYNTHETIC_OUTPUT));
    eprintln!("Synthetic Solidity call used {gas} transaction gas");
    assert_eq!(replay(CALL, SYNTHETIC_BASELINE, false).0, None);
    assert_eq!(replay(CALL, B256::ZERO, true).0, None);
}

#[test]
#[ignore = "requires external calldata, approved baseline hash and expected output"]
fn openvm_external_vector() {
    let input = std::fs::read(std::env::var("OPENVM_CALLDATA").expect("OPENVM_CALLDATA"))
        .expect("read calldata");
    let baseline = std::env::var("OPENVM_BASELINE_HASH")
        .expect("OPENVM_BASELINE_HASH")
        .parse()
        .expect("hex bytes32");
    let expected = std::env::var("OPENVM_EXPECTED_OUTPUT")
        .expect("OPENVM_EXPECTED_OUTPUT")
        .parse()
        .expect("hex bytes32");
    let (output, gas) = replay(&input, baseline, true);
    assert_eq!(output, Some(expected));
    eprintln!("Verified {expected} using {gas} transaction gas");
}

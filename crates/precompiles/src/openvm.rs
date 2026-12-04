// SPDX-License-Identifier: Apache-2.0

use crate::helpers::{
    new_reverted_with_early_penalty, record_cost_or_out_of_gas, PrecompileErrorOrRevert,
};
use alloy_primitives::{address, Address};
use alloy_sol_types::{sol, SolCall};
use arc_openvm_verifier::{BASELINE_BYTES, MAX_PROOF_BYTES};
use reth_ethereum::evm::revm::precompile::{PrecompileError, PrecompileOutput};
use revm_interpreter::Gas;

sol!("../../contracts/src/openvm/IOpenVmV1.sol");

/// First unused reserved address after the Ed25519 precompile on the v0.9.0 base.
pub const OPENVM_ADDRESS: Address = address!("0x1800000000000000000000000000000000000007");

// Private-network pricing pending worst-case calibration on validator hardware.
const BASE_GAS: u64 = 2_000_000;
const GAS_PER_PROOF_BYTE: u64 = 4;

fn verify_gas(len: usize) -> u64 {
    BASE_GAS.saturating_add((len as u64).saturating_mul(GAS_PER_PROOF_BYTE))
}

fn word(input: &mut &[u8]) -> Option<u32> {
    let (word, rest) = input.split_first_chunk::<32>()?;
    if word[..28] != [0; 28] {
        return None;
    }
    *input = rest;
    Some(u32::from_be_bytes(word[28..].try_into().ok()?))
}

/// V1 has exactly two dynamic arguments with a fixed-size baseline. Borrow both slices and
/// require a canonical ABI encoding, including offsets, padding and end-of-input.
fn arguments(mut data: &[u8]) -> Option<(&[u8], &[u8])> {
    let (selector, args) = data.split_first_chunk::<4>()?;
    data = args;
    const SECOND_OFFSET: usize = 64 + 32 + BASELINE_BYTES.next_multiple_of(32);
    if *selector != IOpenVmV1::verifyOpenVmV1Call::SELECTOR
        || word(&mut data)? != 64
        || word(&mut data)? as usize != SECOND_OFFSET
        || word(&mut data)? as usize != BASELINE_BYTES
    {
        return None;
    }
    let (padded_baseline, rest) = data.split_at_checked(BASELINE_BYTES.next_multiple_of(32))?;
    let (baseline, padding) = padded_baseline.split_at(BASELINE_BYTES);
    data = rest;
    let len = word(&mut data)? as usize;
    if !(1..=MAX_PROOF_BYTES).contains(&len) || data.len() != len.next_multiple_of(32) {
        return None;
    }
    let (proof, end) = data.split_at(len);
    (padding.iter().chain(end).all(|&x| x == 0)).then_some((baseline, proof))
}

/// Stateless entry point. The provider supplies only calldata, gas and the gas reservoir.
pub fn run(gas: u64, data: &[u8], reservoir: u64) -> Result<PrecompileOutput, PrecompileError> {
    let mut meter = Gas::new(gas);
    let Some((baseline, proof)) = arguments(data) else {
        return new_reverted_with_early_penalty(meter, reservoir, "Invalid OpenVM calldata").into();
    };
    if let Err(error) = record_cost_or_out_of_gas(&mut meter, reservoir, verify_gas(proof.len())) {
        return error.into();
    }
    match arc_openvm_verifier::verify(baseline, proof) {
        Ok(output) => Ok(PrecompileOutput::new(
            meter.used(),
            output.to_vec().into(),
            reservoir,
        )),
        Err(_) => {
            PrecompileErrorOrRevert::new_reverted(meter, reservoir, "OpenVM verification failed")
                .into()
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::arithmetic_side_effects,
    reason = "Offsets and costs use the fixed test vector"
)]
mod tests {
    use super::*;
    use alloy_primitives::hex;
    use revm::precompile::PrecompileHalt;

    const VECTOR: &[u8] = include_bytes!("../../openvm-verifier/tests/vectors/synthetic.call");

    #[test]
    fn openvm_v1_selector_is_stable_and_other_versions_revert() {
        assert_eq!(IOpenVmV1::verifyOpenVmV1Call::SELECTOR, hex!("168e92e0"));
        let mut call = VECTOR.to_vec();
        let v2 = alloy_primitives::keccak256(b"verifyOpenVmV2(bytes,bytes)");
        call[..4].copy_from_slice(&v2[..4]);
        let result = run(u64::MAX, &call, 77).expect("precompile output");
        assert!(result.is_revert());
        assert_eq!(result.reservoir, 77);
    }

    #[test]
    fn openvm_valid_proof_and_exact_gas_boundary() {
        let (_, proof) = arguments(VECTOR).expect("canonical test vector");
        let gas = verify_gas(proof.len());
        let valid = run(gas, VECTOR, 77).expect("precompile output");
        assert!(valid.is_success());
        assert_eq!(
            valid.bytes.as_ref(),
            &hex!("c4a9f13f6692e407cb10c1e20ac00b8c8623c5665aeb8004664ed3170e112112")
        );
        assert_eq!(
            (valid.gas_used, valid.state_gas_used, valid.reservoir),
            (gas, 0, 77)
        );
        let oog = run(gas - 1, VECTOR, 77).expect("halt result");
        assert_eq!(oog.halt_reason(), Some(&PrecompileHalt::OutOfGas));
        assert_eq!(oog.reservoir, 77);
    }

    #[test]
    fn openvm_rejects_wrong_statement_and_proof() {
        let (baseline, proof) = arguments(VECTOR).expect("canonical test vector");
        for offset in [0, 32, 64, 68, 132, 196] {
            let mut other = baseline.to_vec();
            other[offset + 3] ^= 1;
            assert!(arc_openvm_verifier::verify(&other, proof).is_err());
        }
        let mut bad = VECTOR.to_vec();
        // Alter the final authenticated public-values commitment before the no-deferral suffix.
        let proof_start = VECTOR.len() - proof.len().next_multiple_of(32);
        bad[proof_start + proof.len() - 5] ^= 1;
        let rejected = run(u64::MAX, &bad, 19).expect("revert result");
        assert!(rejected.is_revert());
        assert_eq!(rejected.reservoir, 19);
        assert_eq!(rejected.gas_used, verify_gas(proof.len()));

        // V1 ends in 32 public values, their eight-limb commitment, and one deferral byte.
        let mut wrong_journal = proof.to_vec();
        wrong_journal[proof.len() - 1 - 32 - 4] ^= 1;
        assert!(arc_openvm_verifier::verify(baseline, &wrong_journal).is_err());
        let mut wrong_inner = proof.to_vec();
        wrong_inner[8] ^= 1;
        assert!(arc_openvm_verifier::verify(baseline, &wrong_inner).is_err());

        let mut trailing = proof.to_vec();
        trailing.push(0);
        assert!(arc_openvm_verifier::verify(baseline, &trailing).is_err());
        assert!(arc_openvm_verifier::verify(baseline, &proof[..proof.len() - 1]).is_err());
        let mut noncanonical = baseline.to_vec();
        noncanonical[..4].copy_from_slice(&2_013_265_921u32.to_be_bytes());
        assert!(arc_openvm_verifier::verify(&noncanonical, proof).is_err());
    }

    #[test]
    fn openvm_rejects_noncanonical_abi_and_oversize() {
        for offset in [0, 4, 35, 67, 99, 424, 452] {
            let mut bad = VECTOR.to_vec();
            bad[offset] ^= 1;
            assert!(arguments(&bad).is_none());
        }
        let mut trailing = VECTOR.to_vec();
        trailing.push(0);
        assert!(arguments(&trailing).is_none());
        assert!(run(u64::MAX, &[], 0).expect("revert result").is_revert());
        let bytes = IOpenVmV1::verifyOpenVmV1Call {
            baseline: vec![0; BASELINE_BYTES].into(),
            proof: vec![0; MAX_PROOF_BYTES + 1].into(),
        }
        .abi_encode();
        assert!(arguments(&bytes).is_none());
    }
}

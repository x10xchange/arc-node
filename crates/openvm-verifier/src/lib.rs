// SPDX-License-Identifier: Apache-2.0
//! CPU verifier for profile V1. All application-specific commitments are explicit inputs.

use openvm_circuit::system::memory::dimensions::MemoryDimensions;
use openvm_stark_sdk::config::baby_bear_poseidon2::F;
use openvm_verify_stark_host::{
    pvs::VkCommit,
    verify_vm_stark_proof_decoded,
    vk::{VerificationBaseline, VmStarkVerifyingKey},
    VmStarkProof,
};
use p3_field::{PrimeCharacteristicRing, PrimeField32};

pub const BASELINE_BYTES: usize = 324;
pub const MAX_PROOF_BYTES: usize = 512 * 1024;
const RECURSION_KEY: &[u8] = include_bytes!("../keys/v2.1-internal.vk");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    Baseline,
    Proof,
    ProfileKey,
}

fn read_field(bytes: &mut &[u8]) -> Result<F, VerifyError> {
    let (word, remaining) = bytes
        .split_first_chunk::<4>()
        .ok_or(VerifyError::Baseline)?;
    let value = u32::from_be_bytes(*word);
    if value >= F::ORDER_U32 {
        return Err(VerifyError::Baseline);
    }
    *bytes = remaining;
    Ok(F::from_u32(value))
}

fn read_digest(bytes: &mut &[u8]) -> Result<[F; 8], VerifyError> {
    let mut digest = [F::ZERO; 8];
    for limb in &mut digest {
        *limb = read_field(bytes)?;
    }
    Ok(digest)
}

fn read_commit(bytes: &mut &[u8]) -> Result<VkCommit<F>, VerifyError> {
    Ok(VkCommit {
        cached_commit: read_digest(bytes)?,
        vk_pre_hash: read_digest(bytes)?,
    })
}

fn decode_baseline(mut bytes: &[u8]) -> Result<VerificationBaseline, VerifyError> {
    if bytes.len() != BASELINE_BYTES {
        return Err(VerifyError::Baseline);
    }
    Ok(VerificationBaseline {
        program_commit: read_digest(&mut bytes)?,
        initial_state: read_digest(&mut bytes)?,
        initial_pc: read_field(&mut bytes)?,
        memory_dimensions: MemoryDimensions::new(3, 26),
        num_user_pvs: 32,
        app_vk_commit: read_commit(&mut bytes)?,
        leaf_vk_commit: read_commit(&mut bytes)?,
        internal_for_leaf_vk_commit: read_commit(&mut bytes)?,
        internal_recursive_vk_commit: read_commit(&mut bytes)?,
        expected_def_hook_commit: None,
    })
}

/// Returns the 32 authenticated public bytes. The consumer must authorize the entire baseline.
/// The only data ever decoded using bitcode is the fixed profile key compiled into this crate.
pub fn verify(baseline: &[u8], proof: &[u8]) -> Result<[u8; 32], VerifyError> {
    if proof.is_empty() || proof.len() > MAX_PROOF_BYTES {
        return Err(VerifyError::Proof);
    }
    let vk = VmStarkVerifyingKey {
        baseline: decode_baseline(baseline)?,
        mvk: bitcode::deserialize(RECURSION_KEY).map_err(|_| VerifyError::ProfileKey)?,
    };
    let decoded = VmStarkProof::decode_from_bytes_using_vk(&vk.mvk, &vk.baseline, proof)
        .map_err(|_| VerifyError::Proof)?;
    if decoded.deferral_merkle_proofs.is_some() {
        return Err(VerifyError::Proof);
    }
    verify_vm_stark_proof_decoded(&vk, &decoded).map_err(|_| VerifyError::Proof)?;
    let values: &[F; 32] = decoded
        .user_pvs_proof
        .public_values
        .as_slice()
        .try_into()
        .map_err(|_| VerifyError::Proof)?;
    let mut output = [0; 32];
    for (byte, field) in output.iter_mut().zip(values) {
        *byte = u8::try_from(field.as_canonical_u32()).map_err(|_| VerifyError::Proof)?;
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::RECURSION_KEY;
    use sha2::{Digest, Sha256};

    #[test]
    fn v1_recursive_verification_key_is_pinned() {
        assert_eq!(
            format!("{:x}", Sha256::digest(RECURSION_KEY)),
            "f0466ad79c4095f457cdae30783b434187a678f1497f58ad699594ed555dc484"
        );
    }
}

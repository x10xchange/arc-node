// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/// @notice Experimental OpenVM v2.1 recursive STARK verifier, profile V1.
/// @dev An integrating contract must authorize the entire baseline and validate the journal
///      against its settlement state. Call failure or an unexpected return length rejects the proof.
interface IOpenVmV1 {
    function verifyOpenVmV1(bytes calldata baseline, bytes calldata proof)
        external pure returns (bytes32 publicOutput);
}

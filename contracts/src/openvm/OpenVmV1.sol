// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IOpenVmV1} from "./IOpenVmV1.sol";

library OpenVmV1 {
    address internal constant VERIFIER = 0x1800000000000000000000000000000000000007;

    error UnauthorizedBaseline();
    error VerificationFailed();

    /// @param trustedBaselineHash A commitment supplied by trusted application configuration.
    function verify(bytes32 trustedBaselineHash, bytes memory baseline, bytes memory proof)
        internal view returns (bytes32 publicOutput)
    {
        if (keccak256(baseline) != trustedBaselineHash) revert UnauthorizedBaseline();
        (bool success, bytes memory output) =
            VERIFIER.staticcall(abi.encodeCall(IOpenVmV1.verifyOpenVmV1, (baseline, proof)));
        if (!success || output.length != 32) revert VerificationFailed();
        return abi.decode(output, (bytes32));
    }
}

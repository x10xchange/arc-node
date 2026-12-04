// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {OpenVmV1} from "../../src/openvm/OpenVmV1.sol";

/// Test caller. The fixture initializes its trusted baseline hash in storage slot zero.
contract SyntheticCaller {
    bytes32 private trustedBaselineHash;

    constructor(bytes32 baselineHash) {
        trustedBaselineHash = baselineHash;
    }

    function verifyOpenVmV1(bytes memory baseline, bytes memory proof) external view returns (bytes32) {
        return OpenVmV1.verify(trustedBaselineHash, baseline, proof);
    }
}

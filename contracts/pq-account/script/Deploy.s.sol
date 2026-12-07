// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {Script} from "forge-std/Script.sol";
import {PqAccount} from "../src/PqAccount.sol";

/// Deploys one PqAccount against the canonical EntryPoint v0.7 (0x0000000071727De22E5E9d8BAf0edAc6f37da032 on public networks).
/// PQ_PUB_SEED and PQ_LEAF are the first WOTS+ key's public values (hashsig.ts `wotsKeyPair(...).publicKey`: seed || leaf).
/// Not run against a public network by this repository's tests: that needs a funded key and an RPC endpoint.
///   forge script script/Deploy.s.sol --rpc-url $RPC --private-key $KEY --broadcast
contract Deploy is Script {
    address constant ENTRY_POINT_V07 = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;

    function run() external returns (PqAccount account) {
        vm.startBroadcast();
        account = new PqAccount(ENTRY_POINT_V07, vm.envBytes32("PQ_PUB_SEED"), vm.envBytes32("PQ_LEAF"));
        vm.stopBroadcast();
    }
}

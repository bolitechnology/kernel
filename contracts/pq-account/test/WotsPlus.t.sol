// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {WotsPlus} from "../src/WotsPlus.sol";
import {WotsSigner} from "./WotsSigner.sol";

contract Harness {
    function verify(bytes32 pubSeed, bytes32 leaf, bytes32 m, bytes calldata sig) external view returns (bool) {
        return WotsPlus.verify(pubSeed, leaf, m, sig);
    }
}

/// Known answers: signatures made by the XMSS reference implementation (github.com/XMSS/xmss-reference, CC0) for the
/// secret seed 0..31 and the public seed 100..131, as in tools/pq-kat of the verifier core and test/vectors of this repository.
contract WotsPlusTest is Test {
    Harness h = new Harness();
    bytes32 pubSeed;
    bytes32 leaf;
    bytes32 secretSeed;

    function setUp() public {
        string memory j = vm.readFile("test/fixtures/wots-kat.json");
        pubSeed = vm.parseJsonBytes32(j, ".pub_seed");
        leaf = vm.parseJsonBytes32(j, ".leaf");
        secretSeed = vm.parseJsonBytes32(j, ".secret_seed");
    }

    function _sig(uint256 i) internal view returns (bytes memory sig, bytes32 m) {
        string memory j = vm.readFile("test/fixtures/wots-kat.json");
        sig = vm.parseJsonBytes(j, string.concat(".sigs[", vm.toString(i), "].sig"));
        m = sha256(bytes(vm.parseJsonString(j, string.concat(".sigs[", vm.toString(i), "].message"))));
    }

    function test_ReferenceSignaturesVerify() public view {
        for (uint256 i = 0; i < 2; i++) {
            (bytes memory sig, bytes32 m) = _sig(i);
            assertTrue(h.verify(pubSeed, leaf, m, sig), "reference signature must verify");
        }
    }

    function test_TestSignerReproducesTheReferenceByteForByte() public view {
        assertEq(WotsSigner.leafOf(secretSeed, pubSeed), leaf);
        for (uint256 i = 0; i < 2; i++) {
            (bytes memory sig, bytes32 m) = _sig(i);
            assertEq(keccak256(WotsSigner.sign(secretSeed, pubSeed, m)), keccak256(sig));
        }
    }

    function test_RejectsAnotherMessage() public view {
        (bytes memory sig,) = _sig(0);
        assertFalse(h.verify(pubSeed, leaf, sha256("another message"), sig));
    }

    function test_RejectsTheOtherMessagesSignature() public view {
        (, bytes32 m0) = _sig(0);
        (bytes memory s1,) = _sig(1);
        assertFalse(h.verify(pubSeed, leaf, m0, s1));
    }

    function test_RejectsAnyFlippedByte() public view {
        (bytes memory sig, bytes32 m) = _sig(0);
        uint256[5] memory at = [uint256(0), 31, 1000, 2143, 2112];
        for (uint256 i = 0; i < at.length; i++) {
            bytes memory bad = sig;
            bad[at[i]] = bytes1(uint8(bad[at[i]]) ^ 1);
            assertFalse(h.verify(pubSeed, leaf, m, bad), "flipped byte must fail");
        }
    }

    function test_RejectsWrongKeyAndLength() public view {
        (bytes memory sig, bytes32 m) = _sig(0);
        assertFalse(h.verify(pubSeed, bytes32(uint256(leaf) ^ 1), m, sig));
        assertFalse(h.verify(bytes32(uint256(pubSeed) ^ 1), leaf, m, sig));
        assertFalse(h.verify(pubSeed, leaf, m, new bytes(2144)));
        bytes memory shortSig = new bytes(2143);
        assertFalse(h.verify(pubSeed, leaf, m, shortSig));
        assertFalse(h.verify(pubSeed, leaf, m, bytes.concat(sig, hex"00")));
    }

    /// A fresh key signs and verifies, and a signature for a smaller checksum is not accepted for a larger digest.
    function testFuzz_FreshKeySignsOnce(bytes32 seedA, bytes32 seedB, bytes32 m, bytes32 other) public view {
        vm.assume(m != other);
        bytes32 l = WotsSigner.leafOf(seedA, seedB);
        bytes memory sig = WotsSigner.sign(seedA, seedB, m);
        assertTrue(h.verify(seedB, l, m, sig));
        assertFalse(h.verify(seedB, l, other, sig));
    }

    /// Gas of one verification of the reference signature (the `verify` call alone, no account around it).
    function test_GasOfVerify() public {
        (bytes memory sig, bytes32 m) = _sig(0);
        uint256 g = gasleft();
        h.verify(pubSeed, leaf, m, sig);
        emit log_named_uint("gas, WOTS+ verify (reference signature 0, external call incl. calldata)", g - gasleft());
    }

    /// Gas depends on the digest: a chain is walked to its end from where the signature stands. The two extremes of the
    /// digit pattern, and the reference signature in between.
    function test_GasRange() public {
        bytes32[3] memory digests = [bytes32(type(uint256).max), sha256(bytes("wots-conformance-message-0")), bytes32(0)];
        string[3] memory names = ["fewest chain steps (digest 0xff..ff)", "reference digest", "most chain steps (digest 0x00..00)"];
        for (uint256 i = 0; i < 3; i++) {
            bytes32 l = WotsSigner.leafOf(secretSeed, pubSeed);
            bytes memory sig = WotsSigner.sign(secretSeed, pubSeed, digests[i]);
            uint256 g = gasleft();
            bool ok = h.verify(pubSeed, l, digests[i], sig);
            emit log_named_uint(string.concat("gas, WOTS+ verify, ", names[i]), g - gasleft());
            assertTrue(ok);
        }
    }
}

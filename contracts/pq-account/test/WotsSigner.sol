// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

/// Test-only WOTS+ signer (RFC 8391, w 16, n 32, SHA-256). It writes the same hash calls as the library in the other
/// direction and is itself pinned by the reference implementation's signature: see WotsPlus.t.sol.
library WotsSigner {
    function sha(uint256 tag, bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(tag, a, b));
    }

    function prf(bytes32 seed, uint256 adrs) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(uint256(3), seed, adrs));
    }

    function sk(bytes32 secretSeed, bytes32 pubSeed, uint256 i) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(uint256(4), secretSeed, pubSeed, i << 64));
    }

    function chain(bytes32 x, uint256 steps, bytes32 seed, uint256 i) internal pure returns (bytes32) {
        for (uint256 j = 0; j < steps; j++) {
            uint256 a = (i << 64) | (j << 32);
            bytes32 key = prf(seed, a);
            bytes32 bm = prf(seed, a | 1);
            x = sha(0, key, x ^ bm);
        }
        return x;
    }

    function randHash(bytes32 l, bytes32 r, bytes32 seed, uint256 adrs) internal pure returns (bytes32) {
        bytes32 key = prf(seed, adrs);
        bytes32 b0 = prf(seed, adrs | 1);
        bytes32 b1 = prf(seed, adrs | 2);
        return sha256(abi.encodePacked(uint256(1), key, l ^ b0, r ^ b1));
    }

    function leafOf(bytes32 secretSeed, bytes32 pubSeed) internal pure returns (bytes32) {
        bytes32[] memory pk = new bytes32[](67);
        for (uint256 i = 0; i < 67; i++) pk[i] = chain(sk(secretSeed, pubSeed, i), 15, pubSeed, i);
        uint256 len = 67;
        uint256 height;
        while (len > 1) {
            for (uint256 i = 0; i < len / 2; i++) {
                pk[i] = randHash(pk[2 * i], pk[2 * i + 1], pubSeed, (uint256(1) << 128) | (height << 64) | (i << 32));
            }
            if (len % 2 == 1) pk[len / 2] = pk[len - 1];
            len = (len + 1) / 2;
            height++;
        }
        return pk[0];
    }

    function digits(bytes32 m) internal pure returns (uint256[67] memory d) {
        uint256 csum;
        for (uint256 i = 0; i < 32; i++) {
            uint256 b = uint8(m[i]);
            d[2 * i] = b >> 4;
            d[2 * i + 1] = b & 15;
            csum += (15 - (b >> 4)) + (15 - (b & 15));
        }
        csum <<= 4;
        d[64] = (csum >> 12) & 15;
        d[65] = (csum >> 8) & 15;
        d[66] = (csum >> 4) & 15;
    }

    function sign(bytes32 secretSeed, bytes32 pubSeed, bytes32 m) internal pure returns (bytes memory sig) {
        uint256[67] memory d = digits(m);
        sig = new bytes(67 * 32);
        for (uint256 i = 0; i < 67; i++) {
            bytes32 v = chain(sk(secretSeed, pubSeed, i), d[i], pubSeed, i);
            assembly { mstore(add(add(sig, 32), mul(i, 32)), v) }
        }
    }
}

// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

/// @title WOTS+ verification, RFC 8391 section 3.1 (w = 16, n = 32, SHA-256)
/// @notice Verifies one stand-alone WOTS+ signature: the public key is the public seed and the compressed key
/// (the L-tree root of the 67 chain tops, RFC 8391 section 4.1.5), the signed value is the 32-byte `message`.
/// Only SHA-256 (the precompile at 0x02) is used. The library arranges hash calls as RFC 8391 says and is pinned by
/// signatures made by the reference implementation (github.com/XMSS/xmss-reference): see test/WotsPlus.t.sol.
/// A key signs once: this library cannot know whether it did; the account contract holds that rule. Not audited.
library WotsPlus {
    uint256 internal constant LEN = 67;
    uint256 internal constant SIGNATURE_LENGTH = 67 * 32;

    // ADRS words (RFC 8391 section 2.5), most significant word first: layer, tree (2 words), type, then three type-specific
    // words and keyAndMask. Layer and tree are zero here. Packed as one uint256.
    uint256 private constant TYPE_OTS = 0;
    uint256 private constant TYPE_LTREE = uint256(1) << 128;

    /// @return ok true when `sig` is a valid WOTS+ signature of `message` under (pubSeed, leaf).
    function verify(bytes32 pubSeed, bytes32 leaf, bytes32 message, bytes calldata sig) internal view returns (bool ok) {
        if (sig.length != SIGNATURE_LENGTH) return false;
        bytes32[] memory pk = new bytes32[](LEN);
        // base-w digits: 64 message nibbles, 3 checksum nibbles
        uint256[67] memory d;
        uint256 csum;
        for (uint256 i = 0; i < 32; i++) {
            uint256 b = uint8(message[i]);
            d[2 * i] = b >> 4;
            d[2 * i + 1] = b & 15;
            csum += (15 - (b >> 4)) + (15 - (b & 15));
        }
        csum <<= 4;
        d[64] = (csum >> 12) & 15;
        d[65] = (csum >> 8) & 15;
        d[66] = (csum >> 4) & 15;
        for (uint256 i = 0; i < LEN; i++) {
            bytes32 x;
            assembly { x := calldataload(add(sig.offset, mul(i, 32))) }
            pk[i] = _chain(x, d[i], 15 - d[i], pubSeed, TYPE_OTS | (i << 64));
        }
        return _ltree(pk, pubSeed) == leaf;
    }

    /// sha256(toByte(3, 32) || seed || adrs)
    function _prf(bytes32 seed, uint256 adrs) private view returns (bytes32 r) {
        assembly {
            let p := mload(0x40)
            mstore(p, 3)
            mstore(add(p, 32), seed)
            mstore(add(p, 64), adrs)
            if iszero(staticcall(gas(), 2, p, 96, p, 32)) { revert(0, 0) }
            r := mload(p)
        }
    }

    /// RFC 8391 algorithm 2 (chaining function): `steps` applications of F from position `start`.
    function _chain(bytes32 x, uint256 start, uint256 steps, bytes32 seed, uint256 adrs) private view returns (bytes32) {
        for (uint256 j = start; j < start + steps; j++) {
            uint256 a = adrs | (j << 32);
            bytes32 key = _prf(seed, a);
            bytes32 bm = _prf(seed, a | 1);
            assembly {
                // F(key, x xor bm) = sha256(toByte(0, 32) || key || (x xor bm))
                let p := mload(0x40)
                mstore(p, 0)
                mstore(add(p, 32), key)
                mstore(add(p, 64), xor(x, bm))
                if iszero(staticcall(gas(), 2, p, 96, p, 32)) { revert(0, 0) }
                x := mload(p)
            }
        }
        return x;
    }

    /// RFC 8391 algorithm 7 (RAND_HASH): H(key, (l xor bm0) || (r xor bm1)) = sha256(toByte(1, 32) || key || ...)
    function _randHash(bytes32 l, bytes32 r, bytes32 seed, uint256 adrs) private view returns (bytes32 out) {
        bytes32 key = _prf(seed, adrs);
        bytes32 b0 = _prf(seed, adrs | 1);
        bytes32 b1 = _prf(seed, adrs | 2);
        assembly {
            let p := mload(0x40)
            mstore(p, 1)
            mstore(add(p, 32), key)
            mstore(add(p, 64), xor(l, b0))
            mstore(add(p, 96), xor(r, b1))
            if iszero(staticcall(gas(), 2, p, 128, p, 32)) { revert(0, 0) }
            out := mload(p)
        }
    }

    /// RFC 8391 algorithm 8 (ltree), key pair address 0: compresses the 67 chain tops into one node.
    function _ltree(bytes32[] memory pk, bytes32 seed) private view returns (bytes32) {
        uint256 len = LEN;
        uint256 height = 0;
        while (len > 1) {
            uint256 half = len / 2;
            for (uint256 i = 0; i < half; i++) {
                pk[i] = _randHash(pk[2 * i], pk[2 * i + 1], seed, TYPE_LTREE | (height << 64) | (i << 32));
            }
            if (len % 2 == 1) pk[half] = pk[len - 1];
            len = (len + 1) / 2;
            height++;
        }
        return pk[0];
    }
}

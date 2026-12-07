// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {IAccount} from "account-abstraction/interfaces/IAccount.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {WotsPlus} from "./WotsPlus.sol";

/// @title A one-time-key smart account (ERC-4337 account interface: the same ABI for EntryPoint v0.7 and v0.8; the interface files are taken at v0.8.0, where they are MIT)
/// @notice Every user operation is signed with a WOTS+ key that is used once. The signature also commits to the next
/// key; once the operation verifies, the current key is marked spent and the next one becomes current. A spent key
/// is refused by the contract (`KeySpent`) whatever is presented with it, so a second operation signed with the same
/// key can never validate. The signer must still never sign twice: the contract protects the account, not the key.
/// Test account for a published test suite. Not audited, not for funds.
contract PqAccount is IAccount {
    uint256 internal constant SIG_VALIDATION_FAILED = 1;

    address public immutable entryPoint;
    bytes32 public currentPubSeed;
    bytes32 public currentLeaf;
    uint256 public keysUsed;
    mapping(bytes32 keyId => bool) public spent;

    event KeyUsed(bytes32 indexed keyId, uint256 indexed index, bytes32 nextKeyId);

    error NotEntryPoint();
    error WrongKey(bytes32 presented, bytes32 current);
    error KeySpent(bytes32 keyId);
    error BadSignatureLength(uint256 got);
    error NextKeyInvalid();
    error CallFailed(bytes reason);

    constructor(address entryPoint_, bytes32 pubSeed, bytes32 leaf) {
        entryPoint = entryPoint_;
        currentPubSeed = pubSeed;
        currentLeaf = leaf;
    }

    receive() external payable {}

    function keyId(bytes32 pubSeed, bytes32 leaf) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(pubSeed, leaf));
    }

    function currentKeyId() public view returns (bytes32) {
        return keyId(currentPubSeed, currentLeaf);
    }

    /// signature = pubSeed (32) || leaf (32) || nextPubSeed (32) || nextLeaf (32) || WOTS+ signature (2144)
    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        returns (uint256 validationData)
    {
        if (msg.sender != entryPoint) revert NotEntryPoint();
        bytes calldata s = op.signature;
        if (s.length != 128 + WotsPlus.SIGNATURE_LENGTH) revert BadSignatureLength(s.length);
        bytes32 pubSeed = bytes32(s[0:32]);
        bytes32 leaf = bytes32(s[32:64]);
        bytes32 nextPubSeed = bytes32(s[64:96]);
        bytes32 nextLeaf = bytes32(s[96:128]);

        bytes32 id = keyId(pubSeed, leaf);
        if (spent[id]) revert KeySpent(id);
        if (id != currentKeyId()) revert WrongKey(id, currentKeyId());
        bytes32 nextId = keyId(nextPubSeed, nextLeaf);
        if (nextLeaf == bytes32(0) || spent[nextId] || nextId == id) revert NextKeyInvalid();

        // The signed value commits to the whole operation and to the key that takes over.
        bytes32 digest = sha256(abi.encodePacked(userOpHash, nextPubSeed, nextLeaf));
        validationData = WotsPlus.verify(pubSeed, leaf, digest, s[128:]) ? 0 : SIG_VALIDATION_FAILED;
        if (validationData == 0) {
            spent[id] = true;
            currentPubSeed = nextPubSeed;
            currentLeaf = nextLeaf;
            emit KeyUsed(id, keysUsed++, nextId);
        }
        if (missingAccountFunds != 0) {
            (bool ok,) = payable(msg.sender).call{value: missingAccountFunds}("");
            (ok);
        }
    }

    function execute(address dest, uint256 value, bytes calldata data) external {
        if (msg.sender != entryPoint) revert NotEntryPoint();
        (bool ok, bytes memory ret) = dest.call{value: value}(data);
        if (!ok) revert CallFailed(ret);
    }
}

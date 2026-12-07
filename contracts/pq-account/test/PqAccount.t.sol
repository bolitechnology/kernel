// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {PqAccount} from "../src/PqAccount.sol";
import {WotsSigner} from "./WotsSigner.sol";

/// The account against the reference ERC-4337 EntryPoint v0.8 (eth-infinitism/account-abstraction, tag v0.8.0): operations
/// go through `handleOps` as a bundler would send them.
contract PqAccountTest is Test {
    EntryPoint ep;
    PqAccount account;
    address payable bundler = payable(address(0xB0B));
    address payable recipient = payable(address(0xCAFE));

    bytes32 seedA = keccak256("key A secret");
    bytes32 pubA = keccak256("key A public seed");
    bytes32 seedB = keccak256("key B secret");
    bytes32 pubB = keccak256("key B public seed");
    bytes32 seedC = keccak256("key C secret");
    bytes32 pubC = keccak256("key C public seed");

    function setUp() public {
        ep = new EntryPoint();
        account = new PqAccount(address(ep), pubA, WotsSigner.leafOf(seedA, pubA));
        vm.deal(address(account), 10 ether);
        ep.depositTo{value: 1 ether}(address(account));
    }

    function _op(uint256 nonce, uint256 amount) internal view returns (PackedUserOperation memory op) {
        op.sender = address(account);
        op.nonce = nonce;
        op.callData = abi.encodeCall(PqAccount.execute, (recipient, amount, ""));
        op.accountGasLimits = bytes32(abi.encodePacked(uint128(1_500_000), uint128(100_000)));
        op.preVerificationGas = 100_000;
        op.gasFees = bytes32(abi.encodePacked(uint128(1 gwei), uint128(1 gwei)));
    }

    /// Signs with (secret, pubSeed) and names the next key; the signature blob as PqAccount reads it.
    function _sign(PackedUserOperation memory op, bytes32 secret, bytes32 pub, bytes32 nextSecret, bytes32 nextPub) internal view {
        bytes32 leaf = WotsSigner.leafOf(secret, pub);
        bytes32 nextLeaf = WotsSigner.leafOf(nextSecret, nextPub);
        op.signature = ""; // userOpHash does not cover the signature
        bytes32 digest = sha256(abi.encodePacked(ep.getUserOpHash(op), nextPub, nextLeaf));
        op.signature = abi.encodePacked(pub, leaf, nextPub, nextLeaf, WotsSigner.sign(secret, pub, digest));
    }

    function _handle(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        ep.handleOps(ops, bundler);
    }

    function test_ValidOperationExecutesAndRotatesTheKey() public {
        PackedUserOperation memory op = _op(0, 1 ether);
        _sign(op, seedA, pubA, seedB, pubB);
        bytes32 first = account.currentKeyId();
        uint256 g = gasleft();
        _handle(op);
        emit log_named_uint("gas, handleOps with one PqAccount operation (EntryPoint v0.8, incl. execution and the 2272-byte signature)", g - gasleft());
        assertEq(recipient.balance, 1 ether);
        assertTrue(account.spent(first));
        assertEq(account.currentKeyId(), account.keyId(pubB, WotsSigner.leafOf(seedB, pubB)));
        assertEq(account.keysUsed(), 1);
    }

    function test_SecondOperationWithTheSameKeyIsRejectedByTheContract() public {
        PackedUserOperation memory first = _op(0, 1 ether);
        _sign(first, seedA, pubA, seedB, pubB);
        _handle(first);
        // The signer misbehaves: it signs a different operation with key A again.
        PackedUserOperation memory second = _op(1, 2 ether);
        _sign(second, seedA, pubA, seedC, pubC);
        bytes32 spentId = account.keyId(pubA, WotsSigner.leafOf(seedA, pubA));
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(PqAccount.KeySpent.selector, spentId)
            )
        );
        _handle(second);
        assertEq(recipient.balance, 1 ether, "the second payment never happened");
    }

    function test_ReplayOfTheSameOperationIsRejected() public {
        PackedUserOperation memory op = _op(0, 1 ether);
        _sign(op, seedA, pubA, seedB, pubB);
        _handle(op);
        // The key it was signed with is spent, so the account refuses it before the nonce is even looked at.
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(PqAccount.KeySpent.selector, account.keyId(pubA, WotsSigner.leafOf(seedA, pubA)))
            )
        );
        _handle(op);
        assertEq(recipient.balance, 1 ether);
    }

    function test_OperationChangedAfterSigningFails() public {
        PackedUserOperation memory op = _op(0, 1 ether);
        _sign(op, seedA, pubA, seedB, pubB);
        op.callData = abi.encodeCall(PqAccount.execute, (recipient, 9 ether, ""));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(op);
        assertFalse(account.spent(account.currentKeyId()));
    }

    function test_SwappingTheNextKeyAfterSigningFails() public {
        PackedUserOperation memory op = _op(0, 1 ether);
        _sign(op, seedA, pubA, seedB, pubB);
        // An attacker rewrites the successor key in the blob (bytes 64..128) to one it controls.
        bytes32 evilPub = keccak256("evil");
        bytes32 evilLeaf = WotsSigner.leafOf(keccak256("evil secret"), evilPub);
        bytes memory s = op.signature;
        assembly {
            mstore(add(s, 96), evilPub)
            mstore(add(s, 128), evilLeaf)
        }
        op.signature = s;
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(op);
    }

    function test_AKeyThatIsNotTheCurrentOneIsRefused() public {
        PackedUserOperation memory op = _op(0, 1 ether);
        _sign(op, seedB, pubB, seedC, pubC); // key B is not yet current
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(PqAccount.WrongKey.selector, account.keyId(pubB, WotsSigner.leafOf(seedB, pubB)), account.currentKeyId())
            )
        );
        _handle(op);
    }

    function test_OnlyTheEntryPointCallsTheAccount() public {
        PackedUserOperation memory op = _op(0, 0);
        vm.expectRevert(PqAccount.NotEntryPoint.selector);
        account.validateUserOp(op, bytes32(0), 0);
        vm.expectRevert(PqAccount.NotEntryPoint.selector);
        account.execute(recipient, 1, "");
    }

    function test_ThreeOperationsInARowEachUseANewKey() public {
        bytes32[4] memory secrets = [seedA, seedB, seedC, keccak256("key D secret")];
        bytes32[4] memory pubs = [pubA, pubB, pubC, keccak256("key D public seed")];
        for (uint256 i = 0; i < 3; i++) {
            PackedUserOperation memory op = _op(i, 0.1 ether);
            _sign(op, secrets[i], pubs[i], secrets[i + 1], pubs[i + 1]);
            _handle(op);
        }
        assertEq(recipient.balance, 0.3 ether);
        assertEq(account.keysUsed(), 3);
    }
}

// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/// A plain test token with a fixed supply minted to one holder. Used by the public test network run, where the
/// account holds no native coin (gas is sponsored) and so pays in a token it deployed for itself. No value.
contract TestToken is ERC20 {
    constructor(address holder, uint256 supply) ERC20("Boli Test Token", "BTT") {
        _mint(holder, supply);
    }
}

// SPDX-License-Identifier: MIT
// EXPECT: LegacyGuarded.viaRequire, LegacyGuarded.viaCast
// Expected because an approved-target list does not clear caller-written call data.
// Solidity 0.4 spelling: the call sits inside require(...), directly after an opening parenthesis, and is guarded by an allowlist on the target.
pragma solidity ^0.4.24;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract LegacyGuarded {
    mapping(address => bool) public allowedTargets;

    function pull(address token, uint256 amt) public {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function viaRequire(address target, bytes data) public {
        require(allowedTargets[target]);
        require(target.call(data));
    }

    function viaCast(address target, bytes data) public {
        require(allowedTargets[target]);
        require(address(target).call(data));
    }
}

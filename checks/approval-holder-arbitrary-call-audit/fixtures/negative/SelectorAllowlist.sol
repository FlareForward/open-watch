// SPDX-License-Identifier: MIT
// EXPECT: none
// A positive selector allowlist of compile-time, non-drain selectors constrains what the call can do, whatever the target: hex literal, X.selector, bytes4(keccak256("...")), a constant, and an OR of constants.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface ISwap {
    function swap(uint256 amt) external;
    function swapExact(uint256 amt) external;
}

abstract contract Holder {
    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }
}

contract AllowHex is Holder {
    function exec(address target, bytes calldata data) external {
        require(bytes4(data) == 0x12aa3caf, "selector");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract AllowMember is Holder {
    function exec(address target, bytes calldata data) external {
        require(bytes4(data) == ISwap.swap.selector, "selector");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract AllowKeccak is Holder {
    function exec(address target, bytes calldata data) external {
        require(bytes4(data) == bytes4(keccak256("swap(uint256)")), "selector");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract AllowConst is Holder {
    bytes4 private constant SWAP = 0x12aa3caf;
    bytes4 private constant SWAP_EXACT = 0x38ed1739;

    function exec(address target, bytes calldata data) external {
        bytes4 sel = bytes4(data);
        require(sel == SWAP, "selector");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function execEither(address target, bytes calldata data) external {
        bytes4 sel = bytes4(data);
        require(sel == SWAP || sel == SWAP_EXACT, "selector");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

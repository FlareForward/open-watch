// SPDX-License-Identifier: MIT
// EXPECT: AsmLocalsRouter.dataOnly, AsmLocalsRouter.targetOnly, AsmLocalsRouter.oneLine
// Assembly locals: calldata pointer derived from a bytes parameter with a fixed target, and a parameter target held in an assembly local.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract AsmLocalsRouter {
    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function dataOnly(bytes memory data) external {
        assembly {
            let t := sload(0)
            let p := add(data, 32)
            let ok := call(gas(), t, 0, p, mload(data), 0, 0)
            if iszero(ok) { revert(0, 0) }
        }
    }

    function targetOnly(address target) external {
        assembly {
            let t := target
            let ok := call(gas(), t, 0, 0x80, 0x44, 0, 0)
            if iszero(ok) { revert(0, 0) }
        }
    }

    function oneLine(address target) external {
        assembly { let t := target let ok := call(gas(), t, 0, 0x80, 0x44, 0, 0) }
    }
}

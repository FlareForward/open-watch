// SPDX-License-Identifier: MIT
// EXPECT: none
// Internal helper that only ever receives fixed arguments is not attacker-reachable.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract WrapRouter {
    address public immutable weth;
    bytes4 private constant DEPOSIT = 0xd0e30db0;

    constructor(address w) {
        weth = w;
    }

    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function wrap(uint256 x) external payable {
        x;
        _exec(weth, abi.encodeWithSelector(DEPOSIT));
    }

    function _exec(address t, bytes memory d) internal {
        (bool ok, ) = t.call{value: msg.value}(d);
        require(ok);
    }
}

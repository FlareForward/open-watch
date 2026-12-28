// SPDX-License-Identifier: MIT
// EXPECT: Router.execute
// The arbitrary call is in an abstract base; the derived contract is the approval holder.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

abstract contract Executor {
    function execute(address target, bytes calldata data) public {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract Router is Executor {
    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }
}

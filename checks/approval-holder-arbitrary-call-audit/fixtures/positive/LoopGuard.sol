// SPDX-License-Identifier: MIT
// EXPECT: LoopRouter.run
// Expected because an approved-target list does not clear caller-written call data.
// Guard on calls[i].target inside the loop body that contains the call.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract LoopRouter {
    mapping(address => bool) public allowedTargets;

    struct Call {
        address target;
        bytes data;
    }

    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function run(Call[] calldata calls) external {
        for (uint256 i = 0; i < calls.length; i++) {
            require(allowedTargets[calls[i].target], "target");
            (bool ok, ) = calls[i].target.call(calls[i].data);
            require(ok);
        }
    }
}

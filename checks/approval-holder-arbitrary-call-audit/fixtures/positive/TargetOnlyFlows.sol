// SPDX-License-Identifier: MIT
// EXPECT: FlowRouter.viaLocal, FlowRouter._drain
// Parameter token reaches a fixed-selector transferFrom call only through a local alias and through an internal helper argument.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract FlowRouter {
    function deposit(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function viaLocal(address token, address victim, uint256 amt) external {
        address t = token;
        (bool ok, ) = t.call(abi.encodeWithSelector(IERC20.transferFrom.selector, victim, msg.sender, amt));
        require(ok);
    }

    function viaInternal(address token, address victim, uint256 amt) external {
        _drain(token, victim, amt);
    }

    function _drain(address t, address victim, uint256 amt) internal {
        (bool ok, ) = t.call(abi.encodeWithSelector(IERC20.transferFrom.selector, victim, msg.sender, amt));
        require(ok);
    }
}

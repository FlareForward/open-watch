// SPDX-License-Identifier: MIT
// EXPECT: LocalRouter.viaLocals, LocalRouter.viaDecode
// Parameter flows through locals and abi.decode into the call.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract LocalRouter {
    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function viaLocals(address target, bytes calldata data) external {
        address t = target;
        bytes memory d = data;
        (bool ok, ) = t.call(d);
        require(ok);
    }

    function viaDecode(bytes calldata payload) external {
        (address t, bytes memory d) = abi.decode(payload, (address, bytes));
        (bool ok, ) = t.call(d);
        require(ok);
    }
}

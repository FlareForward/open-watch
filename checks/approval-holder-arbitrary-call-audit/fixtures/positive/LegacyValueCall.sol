// SPDX-License-Identifier: MIT
// EXPECT: LegacyCall.exec, LegacyCall.execGas, LegacyCall.execGasFirst, LegacyCall.execSpaced
// Solidity 0.6 and earlier spelling: target.call.value(v)(data), with .gas(g) before or after .value(v).
pragma solidity ^0.6.12;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract LegacyCall {
    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function exec(address target, bytes calldata data) external payable {
        (bool ok, ) = target.call.value(msg.value)(data);
        require(ok);
    }

    function execGas(address target, bytes calldata data) external payable {
        (bool ok, ) = target.call.value(msg.value).gas(50000)(data);
        require(ok);
    }

    function execGasFirst(address target, bytes calldata data) external payable {
        (bool ok, ) = target.call.gas(50000).value(msg.value)(data);
        require(ok);
    }

    function execSpaced(address target, bytes calldata data) external payable {
        (bool ok, ) = target.call.value(msg.value)
            (data);
        require(ok);
    }
}

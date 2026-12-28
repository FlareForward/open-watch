// SPDX-License-Identifier: MIT
// EXPECT: AddressRouter.run, AddressRouter.runValue
// OpenZeppelin-style Address.functionCall (library form) and target.functionCallWithValue (using-for form).
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

library Address {
    function functionCall(address target, bytes memory data) internal returns (bytes memory) {
        (bool ok, bytes memory ret) = target.call(data);
        require(ok);
        return ret;
    }

    function functionCallWithValue(address target, bytes memory data, uint256 value) internal returns (bytes memory) {
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        require(ok);
        return ret;
    }
}

contract AddressRouter {
    using Address for address;

    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function run(address target, bytes calldata data) external {
        Address.functionCall(target, data);
    }

    function runValue(address target, bytes calldata data) external payable {
        target.functionCallWithValue(data, msg.value);
    }
}

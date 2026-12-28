// SPDX-License-Identifier: MIT
// EXPECT: ParamShapes.viaStruct, ParamShapes.viaArray
// Calldata hidden in a struct parameter and in a bytes[] parameter, fixed target.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract ParamShapes {
    address public immutable exchange;

    struct Swap {
        uint256 amount;
        bytes data;
    }

    constructor(address ex) {
        exchange = ex;
    }

    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function viaStruct(Swap calldata s) external {
        (bool ok, ) = exchange.call(s.data);
        require(ok);
    }

    function viaArray(bytes[] calldata datas) external {
        for (uint256 i = 0; i < datas.length; i++) {
            (bool ok, ) = exchange.call(datas[i]);
            require(ok);
        }
    }
}

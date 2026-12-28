// SPDX-License-Identifier: MIT
// EXPECT: EncodeRouter.viaPacked, EncodeRouter.viaConcat, EncodeRouter.viaSignature, EncodeRouter.viaEncodeCall
// Every way of building calldata whose head the caller controls (encodePacked, bytes.concat, encodeWithSignature) plus abi.encodeCall(transferFrom) on a parameter token.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract EncodeRouter {
    address public immutable exchange;

    constructor(address ex) {
        exchange = ex;
    }

    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function viaPacked(bytes4 sel, uint256 amt) external {
        (bool ok, ) = exchange.call(abi.encodePacked(sel, amt));
        require(ok);
    }

    function viaConcat(bytes4 sel, bytes32 word) external {
        (bool ok, ) = exchange.call(bytes.concat(sel, word));
        require(ok);
    }

    function viaSignature(string calldata sig, uint256 amt) external {
        (bool ok, ) = exchange.call(abi.encodeWithSignature(sig, amt));
        require(ok);
    }

    function viaEncodeCall(address token, address victim, uint256 amt) external {
        (bool ok, ) = token.call(abi.encodeCall(IERC20.transferFrom, (victim, msg.sender, amt)));
        require(ok);
    }
}

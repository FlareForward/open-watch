// SPDX-License-Identifier: MIT
// EXPECT: DrainVariants.approveAny, DrainVariants.pullNft
// Parameter target with a fixed approve selector, and with a fixed safeTransferFrom selector.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IERC721 {
    function safeTransferFrom(address from, address to, uint256 id) external;
}

contract DrainVariants {
    IERC721 public immutable nft;

    constructor(IERC721 n) {
        nft = n;
    }

    function deposit(uint256 id) external {
        nft.safeTransferFrom(msg.sender, address(this), id);
    }

    function approveAny(address token, address spender, uint256 amt) external {
        (bool ok, ) = token.call(abi.encodeWithSelector(IERC20.approve.selector, spender, amt));
        require(ok);
    }

    function pullNft(address collection, address victim, uint256 id) external {
        (bool ok, ) = collection.call(abi.encodeWithSelector(IERC721.safeTransferFrom.selector, victim, msg.sender, id));
        require(ok);
    }
}

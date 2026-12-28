// SPDX-License-Identifier: MIT
// EXPECT: NftRouter.execute
// NFT-flavoured contract: a denylist without safeTransferFrom does not clear.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IERC721 {
    function safeTransferFrom(address from, address to, uint256 id) external;
    function ownerOf(uint256 id) external view returns (address);
}

contract NftRouter {
    IERC721 public immutable nft;

    constructor(IERC721 n) {
        nft = n;
    }

    function deposit(uint256 id) external {
        nft.safeTransferFrom(msg.sender, address(this), id);
    }

    function execute(address target, bytes calldata data) external {
        bytes4 sel = bytes4(data);
        require(sel != IERC20.transferFrom.selector && sel != IERC20.approve.selector, "selector");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

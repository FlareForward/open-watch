// SPDX-License-Identifier: MIT
// EXPECT: none
// NFT-flavoured contract: transferFrom, approve and safeTransferFrom denied, each safeTransferFrom spelling.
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

contract NftDenyRouter {
    IERC721 public immutable nft;

    constructor(IERC721 n) {
        nft = n;
    }

    function deposit(uint256 id) external {
        nft.safeTransferFrom(msg.sender, address(this), id);
    }

    function viaPlainHex(address target, bytes calldata data) external {
        bytes4 sel = bytes4(data);
        if (sel == 0x23b872dd || sel == 0x095ea7b3 || sel == 0x42842e0e) revert();
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function viaDataHex(address target, bytes calldata data) external {
        bytes4 sel = bytes4(data);
        if (sel == 0x23b872dd || sel == 0x095ea7b3 || sel == 0xb88d4fde) revert();
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function viaSignature(address target, bytes calldata data) external {
        bytes4 sel = bytes4(data);
        require(sel != 0x23b872dd && sel != 0x095ea7b3, "erc20");
        require(sel != bytes4(keccak256("safeTransferFrom(address,address,uint256)")), "nft");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

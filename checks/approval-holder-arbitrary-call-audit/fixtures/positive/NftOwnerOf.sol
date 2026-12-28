// SPDX-License-Identifier: MIT
// EXPECT: PositionPuller.execute
// NFT-flavoured through ownerOf only (no ERC721 type name): denylist without safeTransferFrom does not clear.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IPositions {
    function ownerOf(uint256 id) external view returns (address);
    function transferFrom(address from, address to, uint256 id) external;
}

contract PositionPuller {
    IPositions public immutable positions;

    constructor(IPositions p) {
        positions = p;
    }

    function deposit(uint256 id) external {
        require(positions.ownerOf(id) == msg.sender, "owner");
        positions.transferFrom(msg.sender, address(this), id);
    }

    function execute(address target, bytes calldata data) external {
        bytes4 sel = bytes4(data);
        require(sel != IERC20.transferFrom.selector && sel != IERC20.approve.selector, "selector");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

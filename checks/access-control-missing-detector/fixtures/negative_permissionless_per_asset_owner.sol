// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract PermissionlessPerAssetOwnerToken {
    uint256 public nextId = 1;
    mapping(uint256 => address) public ownerOf;
    mapping(address => uint256) public balanceOf;
    mapping(uint256 => bytes32) public tokenNote;

    function mint(address to) external returns (uint256 tokenId) {
        tokenId = nextId++;
        ownerOf[tokenId] = to;
        balanceOf[to] += 1;
    }

    function transferToken(uint256 tokenId, address to) external {
        require(ownerOf[tokenId] == msg.sender, "not token owner");
        ownerOf[tokenId] = to;
        balanceOf[msg.sender] -= 1;
        balanceOf[to] += 1;
    }

    function setTokenNote(uint256 tokenId, bytes32 note) external {
        tokenNote[tokenId] = note;
    }
}

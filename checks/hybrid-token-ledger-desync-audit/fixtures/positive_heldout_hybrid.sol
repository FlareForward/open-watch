// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract IncompleteHybridLedgerExample {
    uint256 public constant unit = 1 ether;
    mapping(address => uint256) public balanceOf;
    mapping(uint256 => address) internal _ownerOf;
    mapping(address => uint256[]) internal _owned;
    mapping(uint256 => uint256) internal _ownedIndex;
    uint256 internal _mintNext = 1;
    uint256[] internal burnedPool;

    function mintFungible(address to, uint256 amount) external {
        uint256 oldBalance = balanceOf[to];
        balanceOf[to] += amount;
        if (oldBalance / unit < balanceOf[to] / unit) {
            _mintOne(to);
        }
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        uint256 oldBalance = balanceOf[msg.sender];
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        if (oldBalance / unit > balanceOf[msg.sender] / unit) {
            uint256 tokenId = _owned[msg.sender][_owned[msg.sender].length - 1];
            burnedPool.push(tokenId);
            _owned[msg.sender].pop();
        }
        return true;
    }

    function reclaimGhost(uint256 tokenId) external {
        require(_ownerOf[tokenId] == msg.sender, "not ownerOf");
        require(_ownedIndex[tokenId] < _owned[msg.sender].length, "not indexed");
        balanceOf[msg.sender] += unit;
    }

    function _mintOne(address to) internal {
        uint256 tokenId;
        if (burnedPool.length != 0) {
            tokenId = burnedPool[burnedPool.length - 1];
            burnedPool.pop();
        } else {
            tokenId = _mintNext++;
        }
        _ownerOf[tokenId] = to;
        _ownedIndex[tokenId] = _owned[to].length;
        _owned[to].push(tokenId);
    }
}

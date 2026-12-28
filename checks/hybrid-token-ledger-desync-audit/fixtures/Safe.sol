// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract SafeHybridLedger {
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
        _syncWholeTokenDelta(to, oldBalance, balanceOf[to]);
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        uint256 fromBefore = balanceOf[msg.sender];
        uint256 toBefore = balanceOf[to];
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        _syncWholeTokenDelta(msg.sender, fromBefore, balanceOf[msg.sender]);
        _syncWholeTokenDelta(to, toBefore, balanceOf[to]);
        return true;
    }

    function reclaimGhost(uint256 tokenId) external {
        require(_canonicalOwner(tokenId) == msg.sender, "not owner");
        require(_owned[msg.sender][_ownedIndex[tokenId]] == tokenId, "desynced");
        revert("no ghost reclaim path");
    }

    function _syncWholeTokenDelta(address account, uint256 oldBalance, uint256 newBalance) internal {
        uint256 oldWhole = oldBalance / unit;
        uint256 newWhole = newBalance / unit;
        if (newWhole > oldWhole) {
            for (uint256 i = oldWhole; i < newWhole; i++) {
                _mintOne(account);
            }
        } else if (oldWhole > newWhole) {
            for (uint256 i = newWhole; i < oldWhole; i++) {
                _burnLast(account);
            }
        }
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

    function _burnLast(address from) internal {
        uint256 lastIndex = _owned[from].length - 1;
        uint256 tokenId = _owned[from][lastIndex];
        _owned[from].pop();
        delete _ownedIndex[tokenId];
        delete _ownerOf[tokenId];
        burnedPool.push(tokenId);
    }

    function _canonicalOwner(uint256 tokenId) internal view returns (address) {
        return _ownerOf[tokenId];
    }
}

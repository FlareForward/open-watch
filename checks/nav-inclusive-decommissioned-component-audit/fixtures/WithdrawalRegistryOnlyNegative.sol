// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ExitLegD {
    function deposit(uint256 assets) external;
    function leave(address owner, uint256 shares) external returns (uint256);
    function balanceOf(address owner) external view returns (uint256);
    function convertToAssets(uint256 shares) external view returns (uint256);
}

contract WithdrawalRegistryOnlyNegative {
    address[] public priced;
    address[] public exits;
    mapping(address => uint256) public gate;

    function addBoth(address leg, uint256 limit) external {
        priced.push(leg);
        exits.push(leg);
        gate[leg] = limit;
    }

    function enter(address leg, uint256 assets) external {
        require(assets <= gate[leg], "closed");
        ExitLegD(leg).deposit(assets);
    }

    function closeForEntryButKeepExit(address leg) external {
        gate[leg] = 0;
        for (uint256 i = 0; i < priced.length; i++) {
            if (priced[i] == leg) {
                priced[i] = priced[priced.length - 1];
                priced.pop();
                break;
            }
        }
    }

    function totalAssets() external view returns (uint256 total) {
        for (uint256 i = 0; i < priced.length; i++) {
            address leg = priced[i];
            uint256 shares = ExitLegD(leg).balanceOf(address(this));
            total += ExitLegD(leg).convertToAssets(shares);
        }
    }

    function withdrawEverywhere(uint256 shares) external returns (uint256 received) {
        for (uint256 i = 0; i < exits.length; i++) {
            address leg = exits[i];
            received += ExitLegD(leg).leave(msg.sender, shares);
        }
    }
}

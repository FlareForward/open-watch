// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ManagedPoolB {
    function deposit(uint256 assets) external;
    function balanceOf(address owner) external view returns (uint256);
    function totalAssets() external view returns (uint256);
    function rebalance(uint256 target) external;
}

contract TemporaryThrottleMonitoredNegative {
    address[] public pools;
    mapping(address => uint256) public ceiling;
    mapping(address => uint256) public target;

    function addPool(address pool, uint256 cap, uint256 desired) external {
        pools.push(pool);
        ceiling[pool] = cap;
        target[pool] = desired;
    }

    function setCeiling(address pool, uint256 cap) external {
        ceiling[pool] = cap;
    }

    function put(address pool, uint256 assets) external {
        require(assets <= ceiling[pool], "over limit");
        ManagedPoolB(pool).deposit(assets);
    }

    function serviceAll() external {
        for (uint256 i = 0; i < pools.length; i++) {
            address pool = pools[i];
            ManagedPoolB(pool).rebalance(target[pool]);
        }
    }

    function totalAssets() external view returns (uint256 total) {
        for (uint256 i = 0; i < pools.length; i++) {
            address pool = pools[i];
            uint256 held = ManagedPoolB(pool).balanceOf(address(this));
            total += held + ManagedPoolB(pool).totalAssets();
        }
    }
}

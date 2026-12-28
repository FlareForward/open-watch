// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface ICapacityObservation {
    function read(address asset) external view returns (uint256);
}

contract HelperDepthCapacity {
    ICapacityObservation internal source;
    mapping(address => uint256) internal factors;
    mapping(address => uint256) internal limits;

    function _bound(address asset, uint256 raw) internal view returns (uint256) {
        uint256 limit = limits[asset];
        return raw > limit ? limit : raw;
    }

    function capacity(address asset, uint256 units) external view returns (uint256) {
        uint256 raw = units * source.read(asset) / 1e18 * factors[asset] / 1e18;
        return _bound(asset, raw);
    }
}

contract ModifierDepthCapacity {
    ICapacityObservation internal source;
    mapping(address => uint256) internal factors;
    mapping(address => uint256) internal limits;

    modifier withinDepth(address asset, uint256 units) {
        require(units * factors[asset] / 1e18 <= limits[asset], "depth");
        _;
    }

    function capacity(address asset, uint256 units) external view withinDepth(asset, units) returns (uint256) {
        return units * source.read(asset) / 1e18 * factors[asset] / 1e18;
    }
}

abstract contract DepthBase {
    mapping(address => uint256) internal limits;

    function _bound(address asset, uint256 raw) internal view returns (uint256) {
        uint256 limit = limits[asset];
        return raw > limit ? limit : raw;
    }
}

contract InheritedDepthCapacity is DepthBase {
    ICapacityObservation internal source;
    mapping(address => uint256) internal factors;

    function capacity(address asset, uint256 units) external view returns (uint256) {
        uint256 raw = units * source.read(asset) / 1e18 * factors[asset] / 1e18;
        return _bound(asset, raw);
    }
}

contract RenamedUnboundedCapacity {
    ICapacityObservation internal a1;
    mapping(address => uint256) internal a2;

    function compute(address x, uint256 y) external view returns (uint256) {
        return y * a1.read(x) / 1e18 * a2[x] / 1e18;
    }
}

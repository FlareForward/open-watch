pragma solidity ^0.8.20;

interface IPositionSource {
    function position(address user) external view returns (uint256, uint256, uint256);
}

contract MiddleSkipAccounting {
    IPositionSource source;

    function readDeposit(address user) internal view returns (uint256 deposited) {
        (deposited, , uint256 index) = source.position(user);
        index;
    }

    function totalAssets(address user) external view returns (uint256) {
        return readDeposit(user);
    }
}


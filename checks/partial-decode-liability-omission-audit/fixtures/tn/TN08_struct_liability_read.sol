pragma solidity ^0.8.20;

contract CompleteStructRead {
    struct Position {
        uint256 collateral;
        uint256 liability;
        uint256 timestamp;
    }

    function collateralValue(bytes memory response) external pure returns (uint256) {
        Position memory position = abi.decode(response, (Position));
        return position.collateral - position.liability;
    }
}


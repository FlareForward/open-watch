pragma solidity ^0.8.20;

contract InternalTupleOnly {
    function pair() internal pure returns (uint256, uint256) {
        return (10, 20);
    }

    function nav() external pure returns (uint256 assets) {
        (assets, ) = pair();
    }
}


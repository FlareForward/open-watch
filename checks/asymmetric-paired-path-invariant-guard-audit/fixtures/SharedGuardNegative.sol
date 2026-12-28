// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface SharedPegOracleLike {
    function latestRoundData()
        external
        view
        returns (uint80 roundId, int256 answer, uint256 startedAt, uint256 updatedAt, uint80 answeredInRound);
}

contract SharedGuardNegative {
    SharedPegOracleLike public pegOracle;
    mapping(address => uint256) public stableBalance;
    uint256 public stableSupply;
    uint256 public constant PAR_VALUE = 1e18;
    uint256 public constant MIN_PEG = 0.99e18;
    uint256 public constant MAX_PEG = 1.01e18;

    modifier requirePeg() {
        _requirePeg();
        _;
    }

    function _requirePeg() internal view {
        (, int256 answer,, uint256 updatedAt,) = pegOracle.latestRoundData();
        uint256 livePrice = uint256(answer);
        require(updatedAt + 1 hours >= block.timestamp, "stale oracle");
        require(livePrice >= MIN_PEG && livePrice <= MAX_PEG, "depeg");
    }

    function mint(uint256 amount) external requirePeg {
        stableBalance[msg.sender] += amount;
        stableSupply += amount;
    }

    function redeem(uint256 shares) external requirePeg {
        stableBalance[msg.sender] -= shares;
        stableSupply -= shares;
        uint256 collateralOut = shares * PAR_VALUE / 1e18;
        payable(msg.sender).transfer(collateralOut);
    }
}

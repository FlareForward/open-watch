// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface PegOracleLike {
    function latestRoundData()
        external
        view
        returns (uint80 roundId, int256 answer, uint256 startedAt, uint256 updatedAt, uint80 answeredInRound);
}

interface CollateralLike {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract ChiStylePositive {
    PegOracleLike public pegOracle;
    CollateralLike public collateral;
    mapping(address => uint256) public uscBalance;
    uint256 public totalSupply;
    uint256 public constant PAR = 1e18;
    uint256 public constant MIN_PEG = 0.99e18;
    uint256 public constant MAX_PEG = 1.01e18;

    function mint(uint256 collateralAmount) external {
        (, int256 answer,, uint256 updatedAt,) = pegOracle.latestRoundData();
        uint256 livePrice = uint256(answer);
        require(updatedAt + 1 hours >= block.timestamp, "stale oracle");
        require(livePrice >= MIN_PEG && livePrice <= MAX_PEG, "depeg");

        uint256 shares = collateralAmount * livePrice / 1e18;
        uscBalance[msg.sender] += shares;
        totalSupply += shares;
    }

    function redeem(uint256 shares) external {
        uscBalance[msg.sender] -= shares;
        totalSupply -= shares;
        uint256 collateralOut = shares * PAR / 1e18;
        collateral.transfer(msg.sender, collateralOut);
    }
}

pragma solidity ^0.8.20;

contract DisplayOnly {
    function displayedDeposit(bytes memory response) internal pure returns (uint256 deposit) {
        (deposit, , uint256 theme) = abi.decode(response, (uint256, uint256, uint256));
        theme;
    }

    function profileAmount(bytes memory response) external pure returns (uint256) {
        return displayedDeposit(response);
    }
}


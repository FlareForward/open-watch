// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// RECONSTRUCTION: minimal quoted LULA Rental -> recycle -> raw pair debit -> sync mechanism.
interface ILulaPair { function sync() external; }

contract LulaTokenReconstruction {
    mapping(address => uint256) public balanceOf;
    address public uniswapV2Pair;
    address public rentalContract;

    modifier onlyRental() {
        require(msg.sender == rentalContract, "Only Rental");
        _;
    }

    function recycle(uint256 amount) external onlyRental {
        uint256 maxTake = balanceOf[uniswapV2Pair] / 3;
        uint256 actual = amount >= maxTake ? maxTake : amount;
        _basicTransfer(uniswapV2Pair, rentalContract, actual);
        ILulaPair(uniswapV2Pair).sync();
    }

    function _basicTransfer(address sender, address recipient, uint256 amount) internal {
        balanceOf[sender] -= amount;
        balanceOf[recipient] += amount;
    }
}

contract RentalReconstruction {
    LulaTokenReconstruction public token;

    function claimReward(uint256 pending) external {
        token.recycle(pending);
    }
}

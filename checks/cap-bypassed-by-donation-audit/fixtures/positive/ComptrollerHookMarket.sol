// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20ComptrollerHook {
    function balanceOf(address) external view returns (uint256);
    function transferFrom(address, address, uint256) external returns (bool);
}

contract HookComptroller {
    mapping(address => uint256) public marketSupplyCaps;

    function mintAllowed(address market, uint256 amount) external view returns (uint256) {
        uint256 cap = marketSupplyCaps[market];
        uint256 supplied = HookMarket(market).totalSupply()
            * HookMarket(market).exchangeRateStored()
            / 1e18;
        require(supplied + amount <= cap, "supply cap");
        return 0;
    }
}

contract HookMarket {
    HookComptroller public comptroller;
    IERC20ComptrollerHook public underlying;
    uint256 public totalSupply;
    uint256 public totalBorrows;
    uint256 public totalReserves;
    mapping(address => uint256) public balanceOf;

    function getCashPrior() internal view returns (uint256) {
        return underlying.balanceOf(address(this));
    }

    function exchangeRateStored() public view returns (uint256) {
        if (totalSupply == 0) return 1e18;
        return (getCashPrior() + totalBorrows - totalReserves) * 1e18 / totalSupply;
    }

    function mint(uint256 amount) external {
        require(comptroller.mintAllowed(address(this), amount) == 0, "rejected");
        uint256 shares = amount * 1e18 / exchangeRateStored();
        underlying.transferFrom(msg.sender, address(this), amount);
        balanceOf[msg.sender] += shares;
        totalSupply += shares;
    }

    function balanceOfUnderlying(address account) external view returns (uint256) {
        return balanceOf[account] * exchangeRateStored() / 1e18;
    }
}

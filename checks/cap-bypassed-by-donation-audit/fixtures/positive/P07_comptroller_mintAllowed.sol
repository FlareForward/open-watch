// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function balanceOf(address) external view returns (uint256); function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); }

contract Comptroller {
    mapping(address => uint256) public supplyCaps;
    function mintAllowed(address cToken, uint256 amount) external view returns (uint256) {
        uint256 cap = supplyCaps[cToken];
        uint256 total = CToken(cToken).totalSupply() * CToken(cToken).exchangeRateStored() / 1e18;
        require(total + amount <= cap, "market supply cap reached");
        return 0;
    }
}
contract CToken {
    Comptroller public comptroller; IERC20 public underlying;
    uint256 public totalSupply; uint256 public totalBorrows; uint256 public totalReserves;
    mapping(address => uint256) public balanceOf;
    function getCashPrior() internal view returns (uint256) { return underlying.balanceOf(address(this)); }
    function exchangeRateStored() public view returns (uint256) {
        if (totalSupply == 0) return 1e18;
        return (getCashPrior() + totalBorrows - totalReserves) * 1e18 / totalSupply;
    }
    function mint(uint256 amount) external {
        require(comptroller.mintAllowed(address(this), amount) == 0, "rejected");
        uint256 shares = amount * 1e18 / exchangeRateStored();
        underlying.transferFrom(msg.sender, address(this), amount);
        balanceOf[msg.sender] += shares; totalSupply += shares;
    }
    function balanceOfUnderlying(address a) external view returns (uint256) { return balanceOf[a] * exchangeRateStored() / 1e18; }
}

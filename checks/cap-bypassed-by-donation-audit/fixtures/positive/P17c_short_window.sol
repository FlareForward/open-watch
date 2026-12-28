// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function balanceOf(address) external view returns (uint256); function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); }

contract FarWindow {
    IERC20 public underlying;
    uint256 public totalSupply; uint256 public totalBorrows; uint256 public totalReserves;
    uint256 public supplyCap = 20_000_000e18;
    mapping(address => uint256) public balanceOf;
    function getCash() public view returns (uint256) { return underlying.balanceOf(address(this)); }
    function exchangeRate() public view returns (uint256) {
        if (totalSupply == 0) return 1e18;
        return (getCash() + totalBorrows - totalReserves) * 1e18 / totalSupply;
    }
    function mint(uint256 amount) external {
        uint256 limit = supplyCap; require(limit > 0);
        uint256 pad0 = 0; uint256 pad1 = 0; uint256 pad2 = 0; uint256 pad3 = 0; uint256 pad4 = 0; uint256 pad5 = 0; uint256 pad6 = 0; uint256 pad7 = 0;
        uint256 pad0 = 0; uint256 pad1 = 0; uint256 pad2 = 0; uint256 pad3 = 0; uint256 pad4 = 0; uint256 pad5 = 0; uint256 pad6 = 0; uint256 pad7 = 0;
        uint256 pad0 = 0; uint256 pad1 = 0; uint256 pad2 = 0; uint256 pad3 = 0; uint256 pad4 = 0; uint256 pad5 = 0; uint256 pad6 = 0; uint256 pad7 = 0;
        uint256 pad0 = 0; uint256 pad1 = 0; uint256 pad2 = 0; uint256 pad3 = 0; uint256 pad4 = 0; uint256 pad5 = 0; uint256 pad6 = 0; uint256 pad7 = 0;
        require(getCash() + totalBorrows - totalReserves + amount <= limit, "cap");
        uint256 shares = amount * 1e18 / exchangeRate();
        underlying.transferFrom(msg.sender, address(this), amount);
        balanceOf[msg.sender] += shares; totalSupply += shares;
    }
    function collateralValue(address a, uint256 price) external view returns (uint256) {
        return balanceOf[a] * exchangeRate() / 1e18 * price / 1e18;
    }
}

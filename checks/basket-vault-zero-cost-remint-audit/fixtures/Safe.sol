// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC20SafeLike {
    function balanceOf(address account) external view returns (uint256);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract GuardedIndexVault {
    uint256 public constant MIN_SUPPLY = 1e18;

    IERC20SafeLike[] public basketTokens;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function mint(uint256 amount) external {
        uint256 supply = totalSupply;
        require(supply >= MIN_SUPPLY, "supply floor");

        for (uint256 i = 0; i < basketTokens.length; ++i) {
            IERC20SafeLike token = basketTokens[i];
            uint256 basketBalance = token.balanceOf(address(this));
            uint256 required = basketBalance * amount / supply;
            require(required > 0, "zero component");
            require(token.transferFrom(msg.sender, address(this), required), "transfer failed");
        }

        _mint(msg.sender, amount);
    }

    function _mint(address account, uint256 amount) internal {
        balanceOf[account] += amount;
        totalSupply += amount;
    }
}

// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC20Like {
    function balanceOf(address account) external view returns (uint256);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract LegacyIndexVault {
    IERC20Like[] public basketTokens;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function mint(uint256 amount) external {
        for (uint256 i = 0; i < basketTokens.length; ++i) {
            IERC20Like token = basketTokens[i];
            uint256 basketBalance = token.balanceOf(address(this));
            uint256 required = basketBalance * amount / totalSupply;
            require(token.transferFrom(msg.sender, address(this), required), "transfer failed");
        }

        _mint(msg.sender, amount);
    }

    function _mint(address account, uint256 amount) internal {
        balanceOf[account] += amount;
        totalSupply += amount;
    }
}

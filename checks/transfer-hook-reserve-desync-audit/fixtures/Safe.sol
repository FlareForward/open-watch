// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ISafePair {
    function sync() external;
}

contract TransferHookReserveDesyncSafe {
    address public immutable pancakePair;
    uint8 public immutable tokenDecimals;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    uint256 public totalSupply;

    constructor(address pair_) {
        pancakePair = pair_;
        tokenDecimals = 18;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(amount != 0, "zero amount");
        uint256 allowed = allowance[from][msg.sender];
        require(allowed >= amount, "allowance");
        allowance[from][msg.sender] = allowed - amount;
        _update(from, to, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(amount != 0, "zero amount");
        _update(msg.sender, to, amount);
        return true;
    }

    function _update(address from, address to, uint256 amount) internal {
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
    }

    function distributeReward(address to, uint256 amount) external {
        require(to != pancakePair, "pair reward forbidden");
        totalSupply += amount;
        balanceOf[to] += amount;
    }
}

contract PairOwnedLiquidityRemovalSafe {
    address public immutable pancakePair;
    mapping(address => uint256) internal _balances;

    constructor(address pair_) {
        pancakePair = pair_;
    }

    // Clean negative for invariant 5: this obvious LP-removal path is pair-self-gated.
    // The detector suppresses only this narrow case; owner/router/role-gated burns still fire.
    function removeLiquidityBurn(uint256 tokenAmount) external {
        require(msg.sender == pancakePair, "pair only");
        _balances[pancakePair] -= tokenAmount;
        ISafePair(pancakePair).sync();
    }
}

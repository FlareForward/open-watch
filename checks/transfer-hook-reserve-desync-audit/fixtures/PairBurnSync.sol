// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IPairBurnSync {
    function sync() external;
}

contract ExternalRouterBurnSync {
    address public immutable pancakePair;
    address public immutable tradeRouter;
    mapping(address => uint256) internal _balances;

    modifier onlyTradeRouter() {
        require(msg.sender == tradeRouter, "router");
        _;
    }

    constructor(address pair_, address router_) {
        pancakePair = pair_;
        tradeRouter = router_;
    }

    function burn(address from, uint256 amount) external onlyTradeRouter {
        _burn(from, amount);
        IPairBurnSync(pancakePair).sync();
    }

    function _burn(address from, uint256 amount) internal {
        _balances[from] -= amount;
    }
}

contract RoleGatedBurnSync {
    address public immutable ammPair;
    mapping(address => bool) public sniperManagers;
    mapping(address => uint256) internal _balances;

    modifier onlySniperManager() {
        require(sniperManagers[msg.sender], "sniper manager");
        _;
    }

    constructor(address pair_) {
        ammPair = pair_;
    }

    function burn(address account, uint256 amount) external onlySniperManager {
        _burn(account, amount);
        IPairBurnSync(ammPair).sync();
    }

    function _burn(address account, uint256 amount) internal {
        _balances[account] -= amount;
    }
}

contract InternalSellTaxHelperBurnSync {
    address public immutable uniswapV2Pair;
    mapping(address => uint256) internal _balances;

    constructor(address pair_) {
        uniswapV2Pair = pair_;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        _transfer(msg.sender, to, amount);
        return true;
    }

    function _transfer(address from, address to, uint256 amount) internal {
        _balances[from] -= amount;
        _balances[to] += amount;
        if (to == uniswapV2Pair) {
            _burnPairBalanceAndSync();
        }
    }

    function _burnPairBalanceAndSync() internal {
        uint256 pairBalance = _balances[uniswapV2Pair];
        _balances[uniswapV2Pair] -= pairBalance;
        IPairBurnSync(uniswapV2Pair).sync();
    }
}

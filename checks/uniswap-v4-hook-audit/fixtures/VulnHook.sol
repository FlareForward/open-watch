// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

// FIXTURE -- intentionally vulnerable Uniswap v4 hook. NEVER DEPLOY.
// Seeds detector rules:
//   UV4H-001 UNRESTRICTED-CALLBACK   (no poolManager caller guard on callbacks)
//   UV4H-003 DELTA-SETTLEMENT        (BalanceDelta math, no settle/take/assert)
//   UV4H-004 CROSS-CALLBACK-STATE    (beforeSwap writes state afterSwap reads, no guard)
//   UV4H-006 EXIT-BLOCKING-DEPENDENCY (raw oracle/reward calls in exit path)
// Extra incidental seeds: UV4H-002 (no pool allowlist), UV4H-007 (pre-swap
// slot0 read stored as authoritative).

import {IHooks} from "v4-core/interfaces/IHooks.sol";
import {IPoolManager} from "v4-core/interfaces/IPoolManager.sol";
import {PoolKey} from "v4-core/types/PoolKey.sol";
import {PoolId, PoolIdLibrary} from "v4-core/types/PoolId.sol";
import {BalanceDelta} from "v4-core/types/BalanceDelta.sol";
import {Hooks} from "v4-core/libraries/Hooks.sol";

interface IPriceOracle {
    function getPrice(address token) external view returns (uint256);
}

interface IRewardDistributor {
    function payout(address to, uint256 amount) external returns (bool);
}

contract VulnHook is IHooks {
    using PoolIdLibrary for PoolKey;

    IPoolManager public poolManager;
    IPriceOracle public priceOracle;
    IRewardDistributor public rewardsVault;

    int256 public lastSwapAmount;
    uint160 public lastSqrtPrice;
    uint256 public protocolFee;
    mapping(PoolId => uint256) public owed;

    constructor(IPoolManager _poolManager, IPriceOracle _oracle, IRewardDistributor _rewards) {
        poolManager = _poolManager;
        priceOracle = _oracle;
        rewardsVault = _rewards;
    }

    function getHookPermissions() public pure returns (Hooks.Permissions memory) {
        return Hooks.Permissions({
            beforeInitialize: false,
            afterInitialize: false,
            beforeAddLiquidity: false,
            afterAddLiquidity: false,
            beforeRemoveLiquidity: true,
            afterRemoveLiquidity: true,
            beforeSwap: true,
            afterSwap: true,
            beforeDonate: false,
            afterDonate: false,
            beforeSwapReturnDelta: false,
            afterSwapReturnDelta: false,
            afterAddLiquidityReturnDelta: false,
            afterRemoveLiquidityReturnDelta: false
        });
    }

    // VULN (rule 1): anyone can call this callback -- no onlyPoolManager
    // modifier and no msg.sender check.
    // VULN (rule 7): reads slot0 pre-swap and stores it as the swap price.
    function beforeSwap(
        address,
        PoolKey calldata key,
        IPoolManager.SwapParams calldata params,
        bytes calldata
    ) external returns (bytes4) {
        (uint160 sqrtPriceX96,,,) = poolManager.getSlot0(key.toId());
        lastSqrtPrice = sqrtPriceX96;
        lastSwapAmount = params.amountSpecified;
        return IHooks.beforeSwap.selector;
    }

    // VULN (rule 1): unguarded.
    // VULN (rule 3): BalanceDelta arithmetic mixing signs, then credits an
    // accounting mapping with NO settle/take reconciliation and no ==0 assert.
    // VULN (rule 4): consumes lastSwapAmount written by beforeSwap with no
    // reentrancy/nesting guard -- a nested swap in between corrupts it.
    function afterSwap(
        address,
        PoolKey calldata key,
        IPoolManager.SwapParams calldata,
        BalanceDelta delta,
        bytes calldata
    ) external returns (bytes4) {
        int128 amt0 = delta.amount0();
        int128 amt1 = delta.amount1();
        uint256 gross = uint256(int256(amt0)) + uint256(int256(amt1));
        owed[key.toId()] = owed[key.toId()] + gross + uint256(lastSwapAmount) - protocolFee;
        return IHooks.afterSwap.selector;
    }

    // VULN (rule 1): unguarded.
    // VULN (rule 6): raw external calls to a price oracle and a reward
    // distributor sit directly on the liquidity-exit path with no try/catch.
    // If either dependency reverts (paused, empty, upgraded away), LPs can
    // NEVER remove liquidity through this hook.
    function beforeRemoveLiquidity(
        address,
        PoolKey calldata key,
        IPoolManager.ModifyLiquidityParams calldata,
        bytes calldata
    ) external returns (bytes4) {
        uint256 price = priceOracle.getPrice(address(0));
        rewardsVault.payout(msg.sender, owed[key.toId()] * price);
        return IHooks.beforeRemoveLiquidity.selector;
    }

    // VULN (rule 1): unguarded.
    function afterRemoveLiquidity(
        address,
        PoolKey calldata key,
        IPoolManager.ModifyLiquidityParams calldata,
        BalanceDelta,
        bytes calldata
    ) external returns (bytes4) {
        owed[key.toId()] = 0;
        return IHooks.afterRemoveLiquidity.selector;
    }
}

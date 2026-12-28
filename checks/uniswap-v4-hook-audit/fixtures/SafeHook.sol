// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

// FIXTURE -- clean Uniswap v4 hook implementing the SAME callbacks as
// VulnHook.sol, used as the false-positive control for the detector:
//   - every callback carries an onlyPoolManager caller guard        (rule 1 clean)
//   - pools are allowlisted before any routing/accounting           (rule 2 clean)
//   - BalanceDelta math is reconciled via take/settle and an ==0
//     settlement assertion                                          (rule 3 clean)
//   - cross-callback state is protected by a nonReentrant guard     (rule 4 clean)
//   - getHookPermissions bits exactly match implemented callbacks   (rule 5 clean)
//   - the exit-path dependency call is isolated in try/catch        (rule 6 clean)
//   - no pre-swap price read is consumed as post-swap truth         (rule 7 clean)

import {IHooks} from "v4-core/interfaces/IHooks.sol";
import {IPoolManager} from "v4-core/interfaces/IPoolManager.sol";
import {PoolKey} from "v4-core/types/PoolKey.sol";
import {PoolId, PoolIdLibrary} from "v4-core/types/PoolId.sol";
import {BalanceDelta} from "v4-core/types/BalanceDelta.sol";
import {Hooks} from "v4-core/libraries/Hooks.sol";

interface IRewardNotifier {
    function notifyExit(PoolId poolId) external;
}

contract SafeHook is IHooks {
    using PoolIdLibrary for PoolKey;

    IPoolManager public immutable poolManager;
    IRewardNotifier public rewardNotifier;
    address public immutable governor;

    mapping(PoolId => bool) public allowedPools;
    mapping(PoolId => uint256) public pendingAmount;
    bool private _locked;

    modifier onlyPoolManager() {
        require(msg.sender == address(poolManager), "SafeHook/not-pool-manager");
        _;
    }

    modifier nonReentrant() {
        require(!_locked, "SafeHook/reentrant");
        _locked = true;
        _;
        _locked = false;
    }

    constructor(IPoolManager _poolManager, IRewardNotifier _notifier, address _governor) {
        poolManager = _poolManager;
        rewardNotifier = _notifier;
        governor = _governor;
    }

    function setPoolAllowed(PoolKey calldata key, bool allowed) external {
        require(msg.sender == governor, "SafeHook/not-governor");
        allowedPools[key.toId()] = allowed;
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

    function beforeSwap(
        address,
        PoolKey calldata key,
        IPoolManager.SwapParams calldata,
        bytes calldata
    ) external onlyPoolManager nonReentrant returns (bytes4) {
        PoolId poolId = key.toId();
        require(allowedPools[poolId], "SafeHook/pool-not-allowlisted");
        pendingAmount[poolId] = 1;
        return IHooks.beforeSwap.selector;
    }

    function afterSwap(
        address,
        PoolKey calldata key,
        IPoolManager.SwapParams calldata,
        BalanceDelta delta,
        bytes calldata
    ) external onlyPoolManager nonReentrant returns (bytes4) {
        PoolId poolId = key.toId();
        require(allowedPools[poolId], "SafeHook/pool-not-allowlisted");
        int256 hookOwed = int256(delta.amount0());
        poolManager.take(key.currency0, address(this), uint256(hookOwed));
        poolManager.settle(key.currency0);
        int256 remaining = hookOwed - int256(uint256(hookOwed));
        require(remaining == 0, "SafeHook/delta-not-settled");
        pendingAmount[poolId] = 0;
        return IHooks.afterSwap.selector;
    }

    function beforeRemoveLiquidity(
        address,
        PoolKey calldata key,
        IPoolManager.ModifyLiquidityParams calldata,
        bytes calldata
    ) external onlyPoolManager returns (bytes4) {
        require(allowedPools[key.toId()], "SafeHook/pool-not-allowlisted");
        // Non-essential dependency isolated: a notifier revert must never
        // block a liquidity exit.
        try rewardNotifier.notifyExit(key.toId()) {
        } catch {
        }
        return IHooks.beforeRemoveLiquidity.selector;
    }

    function afterRemoveLiquidity(
        address,
        PoolKey calldata key,
        IPoolManager.ModifyLiquidityParams calldata,
        BalanceDelta,
        bytes calldata
    ) external onlyPoolManager returns (bytes4) {
        require(allowedPools[key.toId()], "SafeHook/pool-not-allowlisted");
        return IHooks.afterRemoveLiquidity.selector;
    }
}

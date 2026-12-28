// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IFlowObservation {
    function read(address asset) external view returns (uint256);
}

interface IFlowAction {
    function settleUnits(address account, uint256 units) external;
}

contract HelperDeviationFlow {
    IFlowObservation internal source;
    IFlowAction internal action;
    mapping(address => uint256) internal history;

    function _check(address asset, uint256 nowValue) internal view {
        uint256 oldValue = history[asset];
        require(nowValue >= oldValue ? nowValue - oldValue <= oldValue / 10 : oldValue - nowValue <= oldValue / 10, "jump");
    }

    function settle(address asset, address account, uint256 debt, uint256 units) external {
        uint256 x = source.read(asset);
        _check(asset, x);
        history[asset] = x;
        require(units * x < debt, "safe");
        action.settleUnits(account, units);
    }
}

contract ModifierDelayFlow {
    IFlowObservation internal source;
    IFlowAction internal action;
    mapping(address => uint256) internal history;
    mapping(address => uint256) internal times;

    modifier afterDelay(address asset) {
        require(block.timestamp >= times[asset] + 1 hours, "delay");
        _;
    }

    function settle(address asset, address account, uint256 debt, uint256 units) external afterDelay(asset) {
        uint256 x = source.read(asset);
        history[asset] = x;
        times[asset] = block.timestamp;
        require(units * x < debt, "safe");
        action.settleUnits(account, units);
    }
}

abstract contract HistoricalGuardBase {
    mapping(address => uint256) internal history;

    function _check(address asset, uint256 next) internal view {
        uint256 prior = history[asset];
        require(next >= prior ? next - prior <= prior / 9 : prior - next <= prior / 9, "jump");
    }
}

contract InheritedDeviationFlow is HistoricalGuardBase {
    IFlowObservation internal source;
    IFlowAction internal action;

    function settle(address asset, address account, uint256 debt, uint256 units) external {
        uint256 next = source.read(asset);
        _check(asset, next);
        history[asset] = next;
        require(units * next < debt, "safe");
        action.settleUnits(account, units);
    }
}

contract RenamedImmediateFlow {
    IFlowObservation internal x1;
    IFlowAction internal x2;
    mapping(address => uint256) internal x3;

    function run(address a, address b, uint256 c, uint256 d) external {
        uint256 e = x1.read(a);
        x3[a] = e;
        require(d * e < c, "ok");
        x2.settleUnits(b, d);
    }
}

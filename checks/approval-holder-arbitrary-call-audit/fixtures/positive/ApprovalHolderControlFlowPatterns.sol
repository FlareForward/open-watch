// SPDX-License-Identifier: MIT
// EXPECT: ControlFlowPatternWhileWrapped.exec, ControlFlowPatternAsmVictimPull.exec, ControlFlowPatternLoopUnguarded.exec, ControlFlowPatternConditionalAsm.exec, ControlFlowPatternConditionalFalse.exec, ControlFlowPatternTokenRegistryShape.exec, ControlFlowPatternWrongStatePolarity.exec, ControlFlowPatternMutableInitializedSelectors.exec
pragma solidity ^0.8.20;

interface IERC20ControlFlowPatternP {
    function transferFrom(address, address, uint256) external returns (bool);
    function approve(address, uint256) external returns (bool);
    function isApproved(address) external view returns (bool);
}

contract ControlFlowPatternWhileWrapped {
    mapping(address => bool) public allowed;
    function exec(address token, uint256 amount, uint256 n, address target, bytes calldata data) external {
        IERC20ControlFlowPatternP(token).transferFrom(msg.sender, address(this), amount);
        while (n > 0) if (!allowed[target]) revert("target");
        (bool ok,) = target.call(data); require(ok);
    }
}

contract ControlFlowPatternAsmVictimPull {
    function evidence(address token, uint256 amount) external {
        IERC20ControlFlowPatternP(token).transferFrom(msg.sender, address(this), amount);
    }
    function exec(address token, address victim, uint256 amount) external {
        assembly {
            let m := mload(0x40)
            mstore(m, 0x23b872dd00000000000000000000000000000000000000000000000000000000)
            mstore(add(m, 4), victim)
            mstore(add(m, 36), caller())
            mstore(add(m, 68), amount)
            if iszero(call(gas(), token, 0, m, 100, 0, 32)) { revert(0, 0) }
        }
    }
}

contract ControlFlowPatternLoopUnguarded {
    function exec(address token, uint256 amount, address[] calldata targets, bytes[] calldata data) external {
        IERC20ControlFlowPatternP(token).transferFrom(msg.sender, address(this), amount);
        for (uint256 i; i < targets.length; ++i) {
            (bool ok,) = targets[i].call(data[i]); require(ok);
        }
    }
}

contract ControlFlowPatternConditionalAsm {
    mapping(address => bool) public allowed;
    function exec(address token, uint256 amount, bool strict, address target, bytes calldata data) external {
        IERC20ControlFlowPatternP(token).transferFrom(msg.sender, address(this), amount);
        if (!allowed[target]) { if (strict) { assembly { revert(0, 0) } } }
        (bool ok,) = target.call(data); require(ok);
    }
}

contract ControlFlowPatternConditionalFalse {
    mapping(address => bool) public allowed;
    function exec(address token, uint256 amount, bool strict, address target, bytes calldata data) external {
        IERC20ControlFlowPatternP(token).transferFrom(msg.sender, address(this), amount);
        if (!allowed[target]) { if (strict) { require(false, "target"); } }
        (bool ok,) = target.call(data); require(ok);
    }
}

contract ControlFlowPatternTokenRegistryShape {
    IERC20ControlFlowPatternP public immutable token;
    constructor(IERC20ControlFlowPatternP t) { token = t; }
    function exec(uint256 amount, address target, bytes calldata data) external {
        token.transferFrom(msg.sender, address(this), amount);
        require(token.isApproved(target), "not a registry");
        (bool ok,) = target.call(data); require(ok);
    }
}

contract ControlFlowPatternWrongStatePolarity {
    address public immutable AGG;
    constructor(address a) { AGG = a; }
    function exec(address token, uint256 amount, address target, bytes calldata data) external {
        IERC20ControlFlowPatternP(token).transferFrom(msg.sender, address(this), amount);
        require(target != AGG, "not pinned");
        (bool ok,) = target.call(data); require(ok);
    }
}

contract ControlFlowPatternMutableInitializedSelectors {
    bytes4 public blocked_transferFrom = 0x23b872dd;
    bytes4 public blocked_approve = 0x095ea7b3;
    function setBlocked(bytes4 a, bytes4 b) external { blocked_transferFrom = a; blocked_approve = b; }
    function exec(address token, uint256 amount, address target, bytes calldata data) external {
        IERC20ControlFlowPatternP(token).transferFrom(msg.sender, address(this), amount);
        bytes4 s = bytes4(data[:4]);
        require(s != blocked_transferFrom && s != blocked_approve, "mutable");
        (bool ok,) = target.call(data); require(ok);
    }
}

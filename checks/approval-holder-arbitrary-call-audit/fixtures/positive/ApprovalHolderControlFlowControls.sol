// SPDX-License-Identifier: MIT
// EXPECT: ControlFlowPatternReassignControls.aliasesAfterGuard, ControlFlowPatternReassignControls.afterLoop, ControlFlowPatternReassignControls.assemblyBeforeGuard, ControlFlowPatternOverloadGuard.exec, ControlFlowPatternDelegateGuarded.exec, ControlFlowPatternFreeGuarded.control_flow_patternFreeGuarded, ControlFlowPatternModifierGuarded.hook
// Expected because an approved-target list does not clear caller-written call data.
pragma solidity ^0.8.20;

interface IERC20ControlFlowPatternN {
    function transferFrom(address, address, uint256) external returns (bool);
    function approve(address, uint256) external returns (bool);
}
interface IERC1155ControlFlowPatternN { function safeTransferFrom(address,address,uint256,uint256,bytes calldata) external; }
interface IPermit2ControlFlowPatternN { function transferFrom(address,address,uint160,address) external; }
library TransferHelperControlFlowPatternN {
    function safeTransfer(address token, address to, uint256 amount) internal {
        (bool ok,) = token.call(abi.encodeWithSelector(0xa9059cbb, to, amount)); require(ok);
    }
}

contract ControlFlowPatternReassignControls {
    mapping(address => bool) public allowed;
    function aliasesAfterGuard(address token, uint256 amount, address target, bytes calldata data) external {
        IERC20ControlFlowPatternN(token).transferFrom(msg.sender, address(this), amount);
        require(allowed[target], "target");
        address a = target; address b = a;
        (bool ok,) = b.call(data); require(ok);
    }
    function afterLoop(address token, uint256 amount, address target, bytes[] calldata data) external {
        IERC20ControlFlowPatternN(token).transferFrom(msg.sender, address(this), amount);
        require(allowed[target], "target");
        for (uint256 i; i < data.length; ++i) { (bool ok,) = target.call(data[i]); require(ok); }
        target = address(0);
    }
    function assemblyBeforeGuard(address token, uint256 amount, address target, bytes calldata data) external {
        IERC20ControlFlowPatternN(token).transferFrom(msg.sender, address(this), amount);
        assembly { target := calldataload(data.offset) }
        require(allowed[target], "target");
        (bool ok,) = target.call(data[32:]); require(ok);
    }
}

contract ControlFlowPatternImmutableSelectors {
    bytes4 public immutable blocked_transferFrom = 0x23b872dd;
    bytes4 public immutable blocked_approve = 0x095ea7b3;
    function exec(address token, uint256 amount, address target, bytes calldata data) external {
        IERC20ControlFlowPatternN(token).transferFrom(msg.sender, address(this), amount);
        bytes4 s = bytes4(data[:4]);
        require(s != blocked_transferFrom && s != blocked_approve, "selector");
        (bool ok,) = target.call(data); require(ok);
    }
}

contract ControlFlowPatternPermit2FullDeny {
    IPermit2ControlFlowPatternN public immutable permit2;
    constructor(IPermit2ControlFlowPatternN p) { permit2 = p; }
    function exec(address token, uint160 amount, address target, bytes calldata data) external {
        permit2.transferFrom(msg.sender, address(this), amount, token);
        bytes4 s = bytes4(data[:4]);
        require(s != 0x23b872dd && s != 0x095ea7b3 && s != 0x36c78516, "selector");
        (bool ok,) = target.call(data); require(ok);
    }
}

contract ControlFlowPatternERC1155FullDeny {
    function exec(IERC1155ControlFlowPatternN token, uint256 id, uint256 amount, address target, bytes calldata data) external {
        token.safeTransferFrom(msg.sender, address(this), id, amount, "");
        bytes4 s = bytes4(data[:4]);
        require(s != 0x23b872dd && s != 0x095ea7b3 && s != 0xf242432a, "selector");
        (bool ok,) = target.call(data); require(ok);
    }
}

contract ControlFlowPatternOverloadGuard {
    mapping(address => bool) public allowed;
    function _validate(address target) internal view { require(allowed[target], "target"); }
    function _validate(IERC20ControlFlowPatternN token) internal pure { token; }
    function exec(address token, uint256 amount, address target, bytes calldata data) external {
        IERC20ControlFlowPatternN(token).transferFrom(msg.sender, address(this), amount);
        _validate(target);
        (bool ok,) = target.call(data); require(ok);
    }
}

contract ControlFlowPatternTransferHelperCovered {
    function exec(address tokenIn, address tokenOut, uint256 amount, address target, bytes calldata data) external {
        IERC20ControlFlowPatternN(tokenIn).transferFrom(msg.sender, address(this), amount);
        require(target != tokenIn && target != tokenOut, "token target");
        (bool ok,) = target.call(data); require(ok);
        TransferHelperControlFlowPatternN.safeTransfer(tokenOut, msg.sender, amount);
    }
}

contract ControlFlowPatternDelegateGuarded {
    mapping(address => bool) public allowed;
    function exec(address token, uint256 amount, address target, bytes calldata data) external {
        IERC20ControlFlowPatternN(token).transferFrom(msg.sender, address(this), amount);
        require(allowed[target], "target");
        (bool ok,) = target.delegatecall(data); require(ok);
    }
}

function control_flow_patternFreeGuarded(address target, bytes memory data) { (bool ok,) = target.call(data); require(ok); }
contract ControlFlowPatternFreeGuarded {
    mapping(address => bool) public allowed;
    function exec(address token, uint256 amount, address target, bytes memory data) external {
        IERC20ControlFlowPatternN(token).transferFrom(msg.sender, address(this), amount);
        require(allowed[target], "target");
        control_flow_patternFreeGuarded(target, data);
    }
}

contract ControlFlowPatternModifierGuarded {
    mapping(address => bool) public allowed;
    modifier hook(address target, bytes memory data) {
        _;
        require(allowed[target], "target");
        (bool ok,) = target.call(data); require(ok);
    }
    function exec(address token, uint256 amount, address target, bytes memory data) external hook(target, data) {
        IERC20ControlFlowPatternN(token).transferFrom(msg.sender, address(this), amount);
    }
}

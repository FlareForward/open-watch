// SPDX-License-Identifier: MIT
// EXPECT: NestedMapping.exec, ParenAnd.exec, ParenAnd.execWhole, RegistryArgs.prefix, RegistryArgs.suffix, RegistryArgs.both, LateState.exec, ViewHelperChain.exec, ViewHelperParens.exec, ViewHelperParens.execNegated, HelperDepth.exec, HelperCycle.exec, CompactOr.exec, RevertForms.viaHelper, RevertForms.viaMainReturn, AliasChain.exec, SpacedModifier.exec, NestedThenRevert.exec, UnnamedViewParam.exec
// Expected because an approved-target list does not clear caller-written call data.
// Guard spellings that do constrain the call: nested mapping allowlist, parenthesised conditions, registry calls with extra arguments, an allowlist declared after the function, view helpers (chained, with compound arguments and results), helpers three levels deep, a guard on an alias chain, revert/return with other statements around them, and selector denylists through a copy of the calldata or a [0:4] slice, a modifier written with a space before its argument, a revert that follows a nested block, and an inlined view helper with an unnamed parameter.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IReg {
    function isOk(uint256 a, address t) external view returns (bool);
    function isOkB(address t, uint256 a) external view returns (bool);
    function isOkC(uint256 a, address t, uint256 b) external view returns (bool);
}

abstract contract Holder {
    mapping(address => bool) public allowedTargets;
    bool public ready;
    error NotAllowed();
    event Log(string note);

    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }
}

contract NestedMapping is Holder {
    mapping(address => mapping(address => bool)) public perUser;

    function exec(address target, bytes calldata data) external {
        require(perUser[msg.sender][target], "target");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract ParenAnd is Holder {
    function exec(address target, bytes calldata data, uint256 amount) external {
        require((allowedTargets[target]) && (amount > 0), "target");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function execWhole(address target, bytes calldata data) external {
        require((allowedTargets[target]), "target");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract RegistryArgs is Holder {
    IReg public reg;

    function prefix(address target, bytes calldata data) external {
        require(reg.isOk(1, target), "reg");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function suffix(address target, bytes calldata data) external {
        require(reg.isOkB(target, 1), "reg");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function both(address target, bytes calldata data) external {
        require(reg.isOkC(1, target, 2), "reg");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// The allowlist mapping is declared below the function that reads it.
contract LateState {
    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function exec(address target, bytes calldata data) external {
        require(allowedLate[target], "target");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    mapping(address => bool) public allowedLate;
}

contract ViewHelperChain is Holder {
    function _ok(address a) internal view returns (bool) {
        return allowedTargets[a];
    }

    function _ok2(address a) internal view returns (bool) {
        return _ok(a);
    }

    function _ok3(address a) internal view returns (bool) {
        return _ok2(a);
    }

    function exec(address target, bytes calldata data) external {
        require(_ok3(target), "target");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract ViewHelperParens is Holder {
    function _both(address a, bool b) internal view returns (bool) {
        return allowedTargets[a] && b;
    }

    function _ready(address a) internal view returns (bool) {
        return allowedTargets[a] && ready;
    }

    function exec(address target, bytes calldata data, bool flagA, bool flagB) external {
        require(_both(target, flagA || flagB), "target");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function execNegated(address target, bytes calldata data) external {
        if (!_ready(target)) revert NotAllowed();
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract HelperDepth is Holder {
    function _a(address t) internal view {
        _b(t);
    }

    function _b(address t) internal view {
        _c(t);
    }

    function _c(address t) internal view {
        _d(t);
    }

    function _d(address t) internal view {
        _e(t);
    }

    function _e(address t) internal view {
        require(allowedTargets[t], "target");
    }

    function exec(address target, bytes calldata data) external {
        _a(target);
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// Two helpers that call each other: the walk terminates and still finds the check.
contract HelperCycle is Holder {
    function _ping(address t) internal view {
        _pong(t);
        require(allowedTargets[t], "target");
    }

    function _pong(address t) internal view {
        _ping(t);
    }

    function exec(address target, bytes calldata data) external {
        _ping(target);
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// No spaces around the comparisons: a parenthesised group right after `||`.
contract CompactOr is Holder {
    function exec(address target, bytes calldata data) external {
        require(allowedTargets[target]||(allowedTargets[target]||allowedTargets[target])||allowedTargets[target], "target");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract RevertForms is Holder {
    function _strict(address t) internal view {
        if (!allowedTargets[t]) {
            emit Log("blocked");
            revert NotAllowed();
        }
    }

    function viaHelper(address target, bytes calldata data) external {
        _strict(target);
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function viaMainReturn(address target, bytes calldata data) external {
        if (!allowedTargets[target]) {
            emit Log("no");
            return;
        }
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// The guard names `a`; the call uses `c`, which reaches `a` through `c = b; b = a`.
contract AliasChain is Holder {
    function exec(address target, bytes calldata data) external {
        address a = target;
        require(allowedTargets[a], "target");
        address b = a;
        address c = b;
        (bool ok, ) = c.call(data);
        require(ok);
    }
}

contract SelectorForms is Holder {
    function viaCopy(address target, bytes calldata data) external {
        bytes memory snapshot = data;
        require(bytes4(snapshot) != IERC20.transferFrom.selector && bytes4(snapshot) != IERC20.approve.selector, "selector");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function viaSliceLocal(address target, bytes calldata data) external {
        bytes4 s = bytes4(data[0:4]);
        require(s != IERC20.transferFrom.selector && s != IERC20.approve.selector, "selector");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function viaSliceDirect(address target, bytes calldata data) external {
        require(bytes4(data[0:4]) != IERC20.transferFrom.selector && bytes4(data[0:4]) != IERC20.approve.selector, "selector");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract SpacedModifier is Holder {
    modifier onlyAllowed(address t) {
        require(allowedTargets[t], "target");
        _;
    }

    function exec(address target, bytes calldata data) external onlyAllowed (target) {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// The unconditional revert follows a nested block inside the then-branch.
contract NestedThenRevert is Holder {
    function exec(address target, bytes calldata data, bool verbose) external {
        if (!allowedTargets[target]) {
            if (verbose) {
                emit Log("blocked");
            }
            revert NotAllowed();
        }
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// The first parameter of the inlined view helper is unnamed.
contract UnnamedViewParam is Holder {
    function _check(address, address t) internal view returns (bool) {
        return allowedTargets[t];
    }

    function exec(address target, bytes calldata data) external {
        require(_check(msg.sender, target), "target");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

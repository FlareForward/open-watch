// SPDX-License-Identifier: MIT
// EXPECT: ReassignAfterGuard.exec, StringRevert.exec, NestedRevert.exec, HelperEarlyReturn.exec, HelperAfterCall.exec, HelperClosedBlock.exec, ModifierPostCheck.exec, UnbracedRequire.exec, ElseIfRevert.exec, HelperArityOverload.exec, HelperArgsReassigned.exec, ViewHelperArity.exec, NestedBlockGuard.exec, IfAfterCall.exec, GuardOnUnrelatedLocal.exec
// Allowlist checks that look like guards but do not constrain the call: the checked value is reassigned afterwards, "revert" only appears in a string, the revert is conditional, a helper returns instead of reverting, helper/modifier checks that run too late, in a closed block, on a different overload, or on a value reassigned before the call.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

abstract contract Holder {
    mapping(address => bool) public allowedTargets;
    error NotAllowed();
    event Log(string note);

    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function _check(address t) internal view {
        require(allowedTargets[t], "target");
    }
}

// The checked variable is overwritten with a decoded value before the call.
contract ReassignAfterGuard is Holder {
    function exec(address target, bytes calldata data) external {
        require(allowedTargets[target], "target");
        target = abi.decode(data[:32], (address));
        (bool ok, ) = target.call(data[32:]);
        require(ok);
    }
}

// The word "revert" appears only inside a string literal.
contract StringRevert is Holder {
    function exec(address target, bytes calldata data) external {
        if (!allowedTargets[target]) {
            emit Log("will not revert");
        }
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// The revert is itself conditional.
contract NestedRevert is Holder {
    function exec(address target, bytes calldata data, bool strict) external {
        if (!allowedTargets[target]) {
            if (strict) {
                revert NotAllowed();
            }
        }
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// A `return` inside a helper only leaves the helper.
contract HelperEarlyReturn is Holder {
    function _soft(address t) internal view {
        if (!allowedTargets[t]) {
            return;
        }
    }

    function exec(address target, bytes calldata data) external {
        _soft(target);
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// The helper check runs after the call.
contract HelperAfterCall is Holder {
    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
        _check(target);
    }
}

// The helper check sits in a block that does not enclose the call.
contract HelperClosedBlock is Holder {
    function exec(address target, bytes calldata data, bool strict) external {
        if (strict) {
            _check(target);
        }
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// The modifier checks after the placeholder, i.e. after the function body already ran.
contract ModifierPostCheck is Holder {
    modifier late(address t) {
        _;
        require(allowedTargets[t], "late");
    }

    function exec(address target, bytes calldata data) external late(target) {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// An unbraced `if (strict) require(...)` is conditional.
contract UnbracedRequire is Holder {
    function exec(address target, bytes calldata data, bool strict) external {
        if (strict) require(allowedTargets[target], "target");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// The check lives in an else-if arm, so it only runs when the first condition is false.
contract ElseIfRevert is Holder {
    function exec(address target, bytes calldata data, bool strict) external {
        if (strict) {
            emit Log("strict");
        } else if (!allowedTargets[target]) revert NotAllowed();
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// The guarding helper takes one argument; the call goes through the two-argument overload that checks nothing.
contract HelperArityOverload is Holder {
    function _guard(address t) internal view {
        require(allowedTargets[t], "target");
    }

    function _guard(address t, uint256 x) internal pure {
        x;
        t;
    }

    function exec(address target, bytes calldata data) external {
        _guard(target, 1);
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// The helper validated the old value of `target`; it is replaced before the call.
contract HelperArgsReassigned is Holder {
    function exec(address target, address other, bytes calldata data) external {
        _check(target);
        target = other;
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// The inlined view helper takes two arguments: the one-argument overload with the allowlist is not the one called.
contract ViewHelperArity is Holder {
    function _ok(address t) internal view returns (bool) {
        return allowedTargets[t];
    }

    function _ok(address t, uint256 n) internal pure returns (bool) {
        t;
        return n > 0;
    }

    function exec(address target, bytes calldata data) external {
        require(_ok(target, 1), "target");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// The require sits in an inner block that has already closed when the call runs, inside an outer block.
contract NestedBlockGuard is Holder {
    function exec(address target, bytes calldata data, bool outer) external {
        if (outer) {
            if (data.length > 0) {
                require(allowedTargets[target], "target");
            }
            (bool ok, ) = target.call(data);
            require(ok);
        }
    }
}

// The if-revert allowlist check is written after the call.
contract IfAfterCall is Holder {
    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
        if (!allowedTargets[target]) revert NotAllowed();
    }
}

// The checked name is a local that has nothing to do with the call target.
contract GuardOnUnrelatedLocal is Holder {
    function exec(address target, bytes calldata data) external {
        address other = msg.sender;
        require(allowedTargets[other], "sender");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// SPDX-License-Identifier: MIT
// EXPECT: TupleDecode.exec, MemberAssign.exec, ElseMemberAssign.exec, IfMemberAssign.exec, ReversedChain.exec, HelperBeforeCaller._drain, HelperChainBeforeCaller._second, IndexThenIdent.exec, NestedGroups.exec, MsgDataHelper._exec
// How the caller's parameters reach the call: a tuple decode where only the first member is the target, struct member assignment, an else-arm member assignment, an assignment chain written in reverse order inside a loop, and internal helpers declared above their callers (one and two levels).
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

abstract contract Holder {
    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }
}

// Only `t` is the target; `a` is just an amount. The selector is fixed and the from-argument is a parameter.
contract TupleDecode is Holder {
    function exec(address victim, bytes calldata raw) external {
        (address t, uint256 a) = abi.decode(raw, (address, uint256));
        (bool ok, ) = t.call(abi.encodeWithSelector(IERC20.transferFrom.selector, victim, address(this), a));
        require(ok);
    }
}

contract MemberAssign is Holder {
    struct Job {
        address target;
        bytes data;
    }

    function exec(address target, bytes calldata data) external {
        Job memory job;
        job.target = target;
        job.data = data;
        (bool ok, ) = job.target.call(job.data);
        require(ok);
    }
}

contract ElseMemberAssign is Holder {
    struct Job {
        address target;
        bytes data;
    }

    function exec(address victim, address target, uint256 amt, bool flag) external {
        Job memory job;
        if (flag) {
            job.target = address(this);
        } else job.target = target;
        (bool ok, ) = job.target.call(abi.encodeWithSelector(IERC20.transferFrom.selector, victim, address(this), amt));
        require(ok);
    }
}

// t3 = t2; t2 = t1; t1 = target: reaches t3 only on the third iteration of the loop.
contract ReversedChain is Holder {
    function exec(address victim, address target, uint256 amt) external {
        address t1;
        address t2;
        address t3;
        for (uint256 i = 0; i < 3; i++) {
            t3 = t2;
            t2 = t1;
            t1 = target;
        }
        (bool ok, ) = t3.call(abi.encodeWithSelector(IERC20.transferFrom.selector, victim, address(this), amt));
        require(ok);
    }
}

contract HelperBeforeCaller is Holder {
    function _drain(address t, address victim, uint256 amt) internal {
        (bool ok, ) = t.call(abi.encodeWithSelector(IERC20.transferFrom.selector, victim, address(this), amt));
        require(ok);
    }

    function exec(address token, address victim, uint256 amt) external {
        _drain(token, victim, amt);
    }
}

contract HelperChainBeforeCaller is Holder {
    function _second(address t, address victim, uint256 amt) internal {
        (bool ok, ) = t.call(abi.encodeWithSelector(IERC20.transferFrom.selector, victim, address(this), amt));
        require(ok);
    }

    function _first(address t, address victim, uint256 amt) internal {
        _second(t, victim, amt);
    }

    function exec(address token, address victim, uint256 amt) external {
        _first(token, victim, amt);
    }
}

// A plain `if (flag) job.target = target;` (no braces) assigns the member.
contract IfMemberAssign is Holder {
    struct Job {
        address target;
        bytes data;
    }

    function exec(address victim, address target, uint256 amt, bool flag) external {
        Job memory job;
        if (flag) job.target = target;
        (bool ok, ) = job.target.call(abi.encodeWithSelector(IERC20.transferFrom.selector, victim, address(this), amt));
        require(ok);
    }
}

// The tainted `target` comes after an index expression inside the same right-hand side.
contract IndexThenIdent is Holder {
    address[] public fallbackTargets;

    function exec(address victim, address target, uint256 amt) external {
        address t = fallbackTargets[0] != address(0) ? target : fallbackTargets[0];
        (bool ok, ) = t.call(abi.encodeWithSelector(IERC20.transferFrom.selector, victim, address(this), amt));
        require(ok);
    }
}

// The target is an element of a nested address array chosen by the caller.
contract NestedGroups is Holder {
    function exec(address[][] calldata groups, address victim, uint256 i, uint256 j, uint256 amt) external {
        (bool ok, ) = groups[i][j].call(abi.encodeWithSelector(IERC20.transferFrom.selector, victim, address(this), amt));
        require(ok);
    }
}

// The entry point passes a fixed address, but the internal helper forwards msg.data: caller-controlled calldata all the same.
contract MsgDataHelper is Holder {
    address public immutable impl;

    constructor(address i) {
        impl = i;
    }

    function run() external {
        _exec(impl);
    }

    function _exec(address t) internal {
        (bool ok, ) = t.call(msg.data);
        require(ok);
    }
}

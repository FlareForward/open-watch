// SPDX-License-Identifier: MIT
// EXPECT: ExecChild.execute, GateChild.exec
// Expected because an approved-target list does not clear caller-written call data.
// A child override replaces the parent's function and modifier: the vulnerable parent function and the unguarded parent modifier are not the ones that run.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

abstract contract ExecBase {
    function execute(address target, bytes calldata data) external virtual {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract ExecChild is ExecBase {
    mapping(address => bool) public allowedTargets;

    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function execute(address target, bytes calldata data) external override {
        require(allowedTargets[target], "target");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

abstract contract GateBase {
    mapping(address => bool) public allowedTargets;

    modifier gate(address t) virtual {
        _;
    }

    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }
}

contract GateChild is GateBase {
    modifier gate(address t) override {
        require(allowedTargets[t], "target");
        _;
    }

    function exec(address target, bytes calldata data) external gate(target) {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

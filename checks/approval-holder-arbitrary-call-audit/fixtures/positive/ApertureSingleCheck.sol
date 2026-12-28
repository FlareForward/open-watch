// SPDX-License-Identifier: MIT
// EXPECT: ApertureTokenIn.execute, ApertureTokenOut.execute, ApertureStateToken.execute, ApertureLocalToken.execute, ApertureTargetIsToken.execute
// Aperture class with a target != token check that covers only ONE of the tokens in use: the attacker aims target at another approved token.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

// require(target != tokenIn) only: tokenOut, a second approved token, is still a valid target.
contract ApertureTokenIn {
    function execute(address tokenIn, address tokenOut, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        uint256 beforeOut = IERC20(tokenOut).balanceOf(address(this));
        require(target != tokenIn, "input token");
        (bool ok, ) = target.call(data);
        require(ok);
        require(IERC20(tokenOut).balanceOf(address(this)) >= beforeOut, "slippage");
    }
}

// require(target != tokenOut) only: tokenIn is still reachable.
contract ApertureTokenOut {
    function execute(address tokenIn, address tokenOut, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        uint256 beforeOut = IERC20(tokenOut).balanceOf(address(this));
        require(target != tokenOut, "output token");
        (bool ok, ) = target.call(data);
        require(ok);
        require(IERC20(tokenOut).balanceOf(address(this)) >= beforeOut, "slippage");
    }
}

// The parameter token is checked but the stored asset (also a token in use) is not.
contract ApertureStateToken {
    IERC20 public immutable asset;

    constructor(IERC20 a) {
        asset = a;
    }

    function sweepAsset(uint256 amt) external {
        asset.transfer(msg.sender, amt);
    }

    function execute(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        require(target != tokenIn, "input token");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// The parameter token is checked but a token held in a local variable is not.
contract ApertureLocalToken {
    function execute(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        IERC20 reward = IERC20(0x2222222222222222222222222222222222222222);
        uint256 balBefore = reward.balanceOf(address(this));
        require(target != tokenIn, "input token");
        (bool ok, ) = target.call(data);
        require(ok);
        require(reward.balanceOf(address(this)) >= balBefore, "reward shrank");
    }
}

// The call target is itself read as a token afterwards: it is attacker-chosen, so no target != token check covers it.
contract ApertureTargetIsToken {
    function execute(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        require(target != tokenIn, "input token");
        (bool ok, ) = target.call(data);
        require(ok);
        require(IERC20(target).balanceOf(address(this)) >= 0, "balance");
    }
}

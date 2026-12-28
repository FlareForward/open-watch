// SPDX-License-Identifier: MIT
// EXPECT: none
// target != token checks that cover every token in use: if-revert form, a local alias, helper functions (also nested), state tokens only, IERC721/IERC4626 typed tokens and a file-declared token interface.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IWrapped {
    function deposit() external payable;
}

contract CoverIfRevert {
    function swap(address tokenIn, address tokenOut, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        uint256 beforeOut = IERC20(tokenOut).balanceOf(address(this));
        if (target == tokenIn || target == tokenOut) revert();
        (bool ok, ) = target.call(data);
        require(ok);
        require(IERC20(tokenOut).balanceOf(address(this)) >= beforeOut, "slippage");
    }
}

contract CoverAlias {
    function swap(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        IERC20 tIn = IERC20(tokenIn);
        require(target != address(tIn), "token");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function swapChecksParam(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        IERC20 tIn = IERC20(tokenIn);
        tIn.balanceOf(address(this));
        require(target != tokenIn, "token");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract CoverHelper {
    function _notToken(address t, address a, address b) internal pure {
        require(t != a && t != b, "token");
    }

    function _gate(address t, address x, address y) internal pure {
        _notToken(t, x, y);
    }

    function swap(address tokenIn, address tokenOut, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        uint256 beforeOut = IERC20(tokenOut).balanceOf(address(this));
        _notToken(target, tokenIn, tokenOut);
        (bool ok, ) = target.call(data);
        require(ok);
        require(IERC20(tokenOut).balanceOf(address(this)) >= beforeOut, "slippage");
    }

    function swapNested(address tokenIn, address tokenOut, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        uint256 beforeOut = IERC20(tokenOut).balanceOf(address(this));
        _gate(target, tokenIn, tokenOut);
        (bool ok, ) = target.call(data);
        require(ok);
        require(IERC20(tokenOut).balanceOf(address(this)) >= beforeOut, "slippage");
    }
}

contract CoverStateOnly {
    IERC20 public immutable token0;
    IERC20 public immutable token1;

    constructor(IERC20 a, IERC20 b) {
        token0 = a;
        token1 = b;
    }

    function deposit(uint256 amt) external {
        token0.transferFrom(msg.sender, address(this), amt);
        token1.transferFrom(msg.sender, address(this), amt);
    }

    function exec(address target, bytes calldata data) external {
        require(target != address(token0) && target != address(token1), "pool token");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract CoverOtherTypes {
    function swap(address nftIn, address vaultOut, uint256 id, address target, bytes calldata data) external {
        IERC721(nftIn).transferFrom(msg.sender, address(this), id);
        IERC4626(vaultOut).totalSupply();
        require(target != nftIn && target != vaultOut, "token");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract CoverDeclaredInterface {
    IWrapped public immutable wrapped;

    constructor(IWrapped w) {
        wrapped = w;
    }

    function swap(address tokenIn, uint256 amountIn, address target, bytes calldata data) external payable {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        wrapped.deposit{value: msg.value}();
        require(target != tokenIn && target != address(wrapped), "token");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// SPDX-License-Identifier: MIT
// EXPECT: PinnedToWeth.exec, PinnedToVault.exec, PinnedToMiniToken.exec
// Target pinned to a stored address that is itself a token (WETH, a vault share): require(target == weth) is not an allowlist, the attacker still aims transferFrom at that token. The token type is only known from a file-declared interface (deposit-only, withdraw-only).
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IWethDeposit {
    function deposit() external payable;
}

interface IVaultWithdraw {
    function withdraw(uint256 shares) external;
}

contract PinnedToWeth {
    address public immutable weth;

    constructor(address w) {
        weth = w;
    }

    function wrap() external payable {
        IWethDeposit(weth).deposit{value: msg.value}();
    }

    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function exec(address target, bytes calldata data) external {
        require(target == weth, "only weth");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract PinnedToVault {
    address public immutable vault;

    constructor(address v) {
        vault = v;
    }

    function unwrap(uint256 shares) external {
        IVaultWithdraw(vault).withdraw(shares);
    }

    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function exec(address target, bytes calldata data) external {
        if (target != vault) revert();
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// The pinned address is typed with a contract (not an interface) declared in this file that has token methods.
contract MiniToken {
    function balanceOf(address) external pure returns (uint256) {
        return 0;
    }
}

contract PinnedToMiniToken {
    MiniToken public immutable mini;

    constructor(MiniToken m) {
        mini = m;
    }

    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function exec(address target, bytes calldata data) external {
        require(target == address(mini), "only mini");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// SPDX-License-Identifier: MIT
// EXPECT: none
// Each token-method spelling alone identifies the token compared against the target.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract MethodRouter {
    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function via_balanceOf(address tok_balanceOf, address target, bytes calldata data) external {
        tok_balanceOf.balanceOf(0);
        require(target != tok_balanceOf, "token");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function via_transfer(address tok_transfer, address target, bytes calldata data) external {
        tok_transfer.transfer(0);
        require(target != tok_transfer, "token");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function via_safeTransfer(address tok_safeTransfer, address target, bytes calldata data) external {
        tok_safeTransfer.safeTransfer(0);
        require(target != tok_safeTransfer, "token");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function via_transferFrom(address tok_transferFrom, address target, bytes calldata data) external {
        tok_transferFrom.transferFrom(0);
        require(target != tok_transferFrom, "token");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function via_safeTransferFrom(address tok_safeTransferFrom, address target, bytes calldata data) external {
        tok_safeTransferFrom.safeTransferFrom(0);
        require(target != tok_safeTransferFrom, "token");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function via_approve(address tok_approve, address target, bytes calldata data) external {
        tok_approve.approve(0);
        require(target != tok_approve, "token");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function via_safeApprove(address tok_safeApprove, address target, bytes calldata data) external {
        tok_safeApprove.safeApprove(0);
        require(target != tok_safeApprove, "token");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function via_forceApprove(address tok_forceApprove, address target, bytes calldata data) external {
        tok_forceApprove.forceApprove(0);
        require(target != tok_forceApprove, "token");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function via_allowance(address tok_allowance, address target, bytes calldata data) external {
        tok_allowance.allowance(0);
        require(target != tok_allowance, "token");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function via_ownerOf(address tok_ownerOf, address target, bytes calldata data) external {
        tok_ownerOf.ownerOf(0);
        require(target != tok_ownerOf, "token");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function via_totalSupply(address tok_totalSupply, address target, bytes calldata data) external {
        tok_totalSupply.totalSupply(0);
        require(target != tok_totalSupply, "token");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function via_decimals(address tok_decimals, address target, bytes calldata data) external {
        tok_decimals.decimals(0);
        require(target != tok_decimals, "token");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function via_deposit(address tok_deposit, address target, bytes calldata data) external {
        tok_deposit.deposit(0);
        require(target != tok_deposit, "token");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function via_withdraw(address tok_withdraw, address target, bytes calldata data) external {
        tok_withdraw.withdraw(0);
        require(target != tok_withdraw, "token");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

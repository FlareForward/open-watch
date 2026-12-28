// SPDX-License-Identifier: MIT
// EXPECT: TransferPatternSingleTokenCheck.exec, TransferPatternLibraryPull.exec, TransferPatternSenderAlias.exec, TransferPatternPermit2.exec, TransferPatternReassignedGuard.exec, TransferPatternStringRevert.exec, TransferPatternNestedRevert.exec, TransferPatternHelperReturn.exec
// Each contract isolates one caller-fund or target-guard pattern.
pragma solidity ^0.8.20;

interface ITransferPatternERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface ITransferPatternPermit2 {
    function permitTransferFrom(bytes calldata permit, address owner, bytes calldata signature) external;
}

library TransferPatternSafeTransferLib {
    function safeTransferFrom(address token, address from, address to, uint256 amount) internal {
        (bool ok, ) = token.call(abi.encodeWithSelector(0x23b872dd, from, to, amount));
        require(ok);
    }
}

// Excluding only tokenIn leaves tokenOut available as an approved-token target.
contract TransferPatternSingleTokenCheck {
    function exec(address tokenIn, address tokenOut, address target, bytes calldata data, uint256 amount) external {
        ITransferPatternERC20(tokenIn).transferFrom(msg.sender, address(this), amount);
        ITransferPatternERC20(tokenOut).balanceOf(address(this));
        require(target != tokenIn, "only one token excluded");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// Library-form safeTransferFrom reads the pull origin from argument 1, not the token at argument 0.
contract TransferPatternLibraryPull {
    address public immutable asset;

    constructor(address token) {
        asset = token;
    }

    function deposit(uint256 amount) external {
        TransferPatternSafeTransferLib.safeTransferFrom(asset, msg.sender, address(this), amount);
    }

    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// A local copy of msg.sender is still caller-pull evidence.
contract TransferPatternSenderAlias {
    function deposit(address token, uint256 amount) external {
        address payer = msg.sender;
        ITransferPatternERC20(token).transferFrom(payer, address(this), amount);
    }

    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// The compact three-argument Permit2 form places the owner at argument 1.
contract TransferPatternPermit2 {
    ITransferPatternPermit2 public immutable permit2;

    constructor(ITransferPatternPermit2 p) {
        permit2 = p;
    }

    function exec(bytes calldata permit, bytes calldata sig, address target, bytes calldata data) external {
        permit2.permitTransferFrom(permit, msg.sender, sig);
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

abstract contract TransferPatternHolder {
    mapping(address => bool) public allowedTargets;
    event Note(string text);
    error NotAllowed();

    function deposit(address token, uint256 amount) external {
        ITransferPatternERC20(token).transferFrom(msg.sender, address(this), amount);
    }
}

// The checked target is overwritten before the call.
contract TransferPatternReassignedGuard is TransferPatternHolder {
    function exec(address target, bytes calldata data) external {
        require(allowedTargets[target], "target");
        target = abi.decode(data[:32], (address));
        (bool ok, ) = target.call(data[32:]);
        require(ok);
    }
}

// The word "revert" inside a string literal is not control flow.
contract TransferPatternStringRevert is TransferPatternHolder {
    function exec(address target, bytes calldata data) external {
        if (!allowedTargets[target]) {
            emit Note("will not revert");
        }
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// A revert nested under another condition does not dominate the call.
contract TransferPatternNestedRevert is TransferPatternHolder {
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

// Returning from a helper does not return from the external entry point.
contract TransferPatternHelperReturn is TransferPatternHolder {
    function _softCheck(address target) internal view {
        if (!allowedTargets[target]) {
            return;
        }
    }

    function exec(address target, bytes calldata data) external {
        _softCheck(target);
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

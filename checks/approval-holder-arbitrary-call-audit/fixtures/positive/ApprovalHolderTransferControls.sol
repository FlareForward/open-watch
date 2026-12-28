// SPDX-License-Identifier: MIT
// EXPECT: TransferPatternStableGuard.exec, TransferPatternRealRevert.exec, TransferPatternDominatingRevert.exec, TransferPatternEntryReturn.exec
// Expected because an approved-target list does not clear caller-written call data.
// Matched safe controls for positive/ApprovalHolderTransferPatterns.sol.
pragma solidity ^0.8.20;

interface ITransferPatternControlERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface ITransferPatternControlPermit2 {
    function permitTransferFrom(bytes calldata permit, address owner, bytes calldata signature) external;
}

library TransferPatternControlTransferLib {
    function safeTransferFrom(address token, address from, address to, uint256 amount) internal {
        (bool ok, ) = token.call(abi.encodeWithSelector(0x23b872dd, from, to, amount));
        require(ok);
    }
}

// Every token in use is excluded.
contract TransferPatternAllTokensChecked {
    function exec(address tokenIn, address tokenOut, address target, bytes calldata data, uint256 amount) external {
        ITransferPatternControlERC20(tokenIn).transferFrom(msg.sender, address(this), amount);
        ITransferPatternControlERC20(tokenOut).balanceOf(address(this));
        require(target != tokenIn && target != tokenOut, "token target");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// Argument 0 looks like msg.sender, but the actual pull origin at argument 1 is fixed.
contract TransferPatternLibraryOriginFixed {
    address public immutable treasury;

    constructor(address t) {
        treasury = t;
    }

    function deposit(uint256 amount) external {
        TransferPatternControlTransferLib.safeTransferFrom(msg.sender, treasury, address(this), amount);
    }

    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// The local pull origin holds a fixed treasury, not msg.sender.
contract TransferPatternFixedAlias {
    address public immutable treasury;

    constructor(address t) {
        treasury = t;
    }

    function deposit(address token, uint256 amount) external {
        address payer = treasury;
        ITransferPatternControlERC20(token).transferFrom(payer, address(this), amount);
    }

    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// The compact Permit2 owner is fixed.
contract TransferPatternPermitOwnerFixed {
    ITransferPatternControlPermit2 public immutable permit2;
    address public immutable treasury;

    constructor(ITransferPatternControlPermit2 p, address t) {
        permit2 = p;
        treasury = t;
    }

    function exec(bytes calldata permit, bytes calldata sig, address target, bytes calldata data) external {
        permit2.permitTransferFrom(permit, treasury, sig);
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

abstract contract TransferPatternControlHolder {
    mapping(address => bool) public allowedTargets;
    event Note(string text);
    error NotAllowed();

    function deposit(address token, uint256 amount) external {
        ITransferPatternControlERC20(token).transferFrom(msg.sender, address(this), amount);
    }
}

// The checked target is not reassigned.
contract TransferPatternStableGuard is TransferPatternControlHolder {
    function exec(address target, bytes calldata data) external {
        require(allowedTargets[target], "target");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// This branch really does revert unconditionally.
contract TransferPatternRealRevert is TransferPatternControlHolder {
    function exec(address target, bytes calldata data) external {
        if (!allowedTargets[target]) {
            revert NotAllowed();
        }
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// A nested harmless block is followed by an unconditional revert.
contract TransferPatternDominatingRevert is TransferPatternControlHolder {
    function exec(address target, bytes calldata data, bool strict) external {
        if (!allowedTargets[target]) {
            if (strict) {
                emit Note("strict mode");
            }
            revert NotAllowed();
        }
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// Return in the entry function exits before the call.
contract TransferPatternEntryReturn is TransferPatternControlHolder {
    function exec(address target, bytes calldata data) external {
        if (!allowedTargets[target]) {
            return;
        }
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

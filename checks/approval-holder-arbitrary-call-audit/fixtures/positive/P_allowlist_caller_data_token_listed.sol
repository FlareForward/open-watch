// SPDX-License-Identifier: MIT
// EXPECT: ListedTokenRouter.bridge, ListedPullRouter.settle, PinnedOrListedRouter.forward, ListedAsmRouter.bridge, ListedCopyRouter.bridge, ListedAsmPullRouter.settle
// A list of approved targets says which contract is called, not what the call does: if a token is on the list, caller-written data can spend other users' approvals.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract ListedTokenRouter {
    address public owner;
    mapping(address => bool) public allowedTargets;

    constructor() { owner = msg.sender; }

    function setTarget(address t, bool ok) external {
        require(msg.sender == owner);
        allowedTargets[t] = ok;
    }

    function swap(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function bridge(address target, bytes calldata data) external {
        require(allowedTargets[target], "target not allowed");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// The selector is fixed to the pull itself and the caller names the account to pull from.
contract ListedPullRouter {
    mapping(address => bool) public allowedTargets;

    function deposit(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function settle(address target, address from, address to, uint256 amount) external {
        require(allowedTargets[target], "target not allowed");
        (bool ok, ) = target.call(abi.encodeWithSelector(IERC20.transferFrom.selector, from, to, amount));
        require(ok);
    }
}

// A fixed target on one side of `||` does not help: the list side still lets the caller through.
contract PinnedOrListedRouter {
    address public immutable router;
    mapping(address => bool) public allowedTargets;

    constructor(address r) { router = r; }

    function deposit(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function forward(address target, bytes calldata data) external {
        require(target == router || allowedTargets[target], "target not allowed");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract ListedAsmRouter {
    mapping(address => bool) public allowedTargets;

    function deposit(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function bridge(address target, bytes memory data) external {
        require(allowedTargets[target], "target not allowed");
        bool ok;
        assembly { ok := call(gas(), target, 0, add(data, 32), mload(data), 0, 0) }
        require(ok);
    }
}

// The input buffer is copied straight from the caller's data inside assembly.
contract ListedCopyRouter {
    mapping(address => bool) public allowedTargets;

    function deposit(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function bridge(address target, bytes calldata data) external {
        require(allowedTargets[target], "target not allowed");
        bool ok;
        assembly {
            let p := mload(0x40)
            calldatacopy(p, data.offset, data.length)
            ok := call(gas(), target, 0, p, data.length, 0, 0)
        }
        require(ok);
    }
}

// Built in memory with a fixed pull selector and a caller-chosen account, then sent from assembly.
contract ListedAsmPullRouter {
    mapping(address => bool) public allowedTargets;

    function deposit(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function settle(address target, address from, address to, uint256 amount) external {
        require(allowedTargets[target], "target not allowed");
        bytes memory payload = abi.encodeWithSelector(IERC20.transferFrom.selector, from, to, amount);
        bool ok;
        assembly { ok := call(gas(), target, 0, add(payload, 32), mload(payload), 0, 0) }
        require(ok);
    }
}

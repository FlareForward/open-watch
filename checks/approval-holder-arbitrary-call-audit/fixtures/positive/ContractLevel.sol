// SPDX-License-Identifier: MIT
// EXPECT: DedupBase.exec, NftChild.exec, DocChild.exec, ModChild.exec, AbstractHooks.exec, ModStructChild.exec, ModifierPull.exec
// Contract-level rules: one finding for a function inherited by several contracts, NFT flavour read from a base contract, documentation evidence read from a base contract, and a child modifier that overrides a guarding parent modifier.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IERC721 {
    function safeTransferFrom(address from, address to, uint256 id) external;
    function ownerOf(uint256 id) external view returns (address);
}

// The same vulnerable function is inherited twice: reported once, under the contract that declares it.
contract DedupBase {
    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract DedupChildA is DedupBase {}

contract DedupChildB is DedupBase {}

// The NFT type lives in the base: the denylist must also cover safeTransferFrom.
abstract contract NftBase {
    IERC721 public nft;
}

contract NftChild is NftBase {
    function deposit(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function exec(address target, bytes calldata data) external {
        bytes4 sel = bytes4(data);
        require(sel != IERC20.transferFrom.selector && sel != IERC20.approve.selector, "selector");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// The only allowance wording is a comment in the base contract.
abstract contract DocBase {
    /// @dev Users approve this router once and every swap spends that standing allowance.
    uint256 public constant VERSION = 1;
}

contract DocChild is DocBase {
    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// The child modifier replaces the guarding parent modifier.
abstract contract ModBase {
    mapping(address => bool) public allowedTargets;

    modifier gate(address t) virtual {
        require(allowedTargets[t], "target");
        _;
    }

    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }
}

contract ModChild is ModBase {
    modifier gate(address t) override {
        _;
    }

    function exec(address target, bytes calldata data) external gate(target) {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// Body-less declarations (an abstract function and an abstract modifier) sit above the vulnerable function.
abstract contract AbstractHooks {
    modifier gate(address t) virtual;

    function hook(address t) external virtual;

    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function exec(address target, bytes calldata data) external gate(target) {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// A struct literal in the modifier argument puts a `{` inside the function header.
struct Limits {
    uint256 max;
}

abstract contract ModStruct {
    modifier capped(Limits memory l) {
        l;
        _;
    }

    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }
}

contract ModStructChild is ModStruct {
    function exec(address target, bytes calldata data) external capped(Limits({max: 1})) {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// The only token pull sits in a modifier body.
contract ModifierPull {
    modifier pulling(address token, uint256 amt) {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
        _;
    }

    function work(address token, uint256 amt) external pulling(token, amt) {}

    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// SPDX-License-Identifier: MIT
// EXPECT: TfAhead.forward, TfBehind.forward, ApAhead.forward, ApBehind.forward, StfAhead.forward, StfBehind.forward, MutableDenylist.forward, MutableAllowlist.forward, TransferFromAllowlist.forward, UnrelatedSelector.forward
// Selector denylists that look complete but name a different function (transferFromBatch, mytransferFrom, approveAll, reapprove, safeTransferFromBatch, xsafeTransferFrom), denylists built from mutable storage, a selector allowlist held in mutable storage, and a selector allowlist that permits transferFrom.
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

// transferFrom is "denied" by a different name, approve really is.
contract TfAhead {
    function forward(address tokenIn, uint256 amt, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amt);
        bytes4 sel = bytes4(data);
        require(sel != bytes4(keccak256("transferFromBatch(address[])")) && sel != IERC20.approve.selector, "selector");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract TfBehind {
    function forward(address tokenIn, uint256 amt, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amt);
        bytes4 sel = bytes4(data);
        require(sel != bytes4(keccak256("mytransferFrom(address,address,uint256)")) && sel != IERC20.approve.selector, "selector");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// approve is "denied" by a different name, transferFrom really is.
contract ApAhead {
    function forward(address tokenIn, uint256 amt, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amt);
        bytes4 sel = bytes4(data);
        require(sel != IERC20.transferFrom.selector && sel != bytes4(keccak256("approveAll(address)")), "selector");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract ApBehind {
    function forward(address tokenIn, uint256 amt, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amt);
        bytes4 sel = bytes4(data);
        require(sel != IERC20.transferFrom.selector && sel != bytes4(keccak256("reapprove(address,uint256)")), "selector");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// NFT-flavoured: transferFrom and approve are denied, safeTransferFrom only by a different name.
contract StfAhead {
    IERC721 public immutable nft;

    constructor(IERC721 n) {
        nft = n;
    }

    function deposit(uint256 id) external {
        nft.safeTransferFrom(msg.sender, address(this), id);
    }

    function forward(address target, bytes calldata data) external {
        bytes4 sel = bytes4(data);
        require(sel != IERC20.transferFrom.selector && sel != IERC20.approve.selector, "erc20");
        require(sel != bytes4(keccak256("safeTransferFromBatch(address,uint256[])")), "nft");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract StfBehind {
    IERC721 public immutable nft;

    constructor(IERC721 n) {
        nft = n;
    }

    function deposit(uint256 id) external {
        nft.safeTransferFrom(msg.sender, address(this), id);
    }

    function forward(address target, bytes calldata data) external {
        bytes4 sel = bytes4(data);
        require(sel != IERC20.transferFrom.selector && sel != IERC20.approve.selector, "erc20");
        require(sel != bytes4(keccak256("xsafeTransferFrom(address,address,uint256)")), "nft");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// The denied selectors live in mutable storage: the owner can change them after the fact.
contract MutableDenylist {
    bytes4 public blockedA = 0x23b872dd;
    bytes4 public blockedB = 0x095ea7b3;

    function forward(address tokenIn, uint256 amt, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amt);
        bytes4 sel = bytes4(data);
        require(sel != blockedA && sel != blockedB, "selector");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// The only allowed selector is mutable storage, not a compile-time value.
contract MutableAllowlist {
    bytes4 public allowedSelector = 0x12aa3caf;

    function forward(address tokenIn, uint256 amt, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amt);
        require(bytes4(data) == allowedSelector, "selector");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// Allowing transferFrom is the opposite of a guard.
contract TransferFromAllowlist {
    function forward(address tokenIn, uint256 amt, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amt);
        bytes4 sel = bytes4(data);
        require(sel == IERC20.transferFrom.selector, "selector");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// The denylist is applied to a selector that has nothing to do with the call data.
contract UnrelatedSelector {
    function forward(bytes4 other, address tokenIn, uint256 amt, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amt);
        require(other != IERC20.transferFrom.selector && other != IERC20.approve.selector, "selector");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

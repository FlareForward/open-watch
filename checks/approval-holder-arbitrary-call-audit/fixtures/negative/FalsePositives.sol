// SPDX-License-Identifier: MIT
// EXPECT: none
// Shapes that must stay quiet: a hand-rolled transferFrom helper that only ever pulls from msg.sender, assembly ETH payouts whose input size is 0x0, an assembly call whose target is a constant and whose input pointer is a plain number, a fixed-target call whose calldata only mentions a lowercase uint parameter, and a helper overload that is never reached with tainted arguments, a comparison in a return statement, unnamed parameters, a hex literal that looks like a parameter name, a helper that shares a name with a Permit2 method, and a local that holds a fixed treasury address.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract HandRolledSafeOnly {
    function safeTransferFrom(address token, address from, address to, uint256 value) internal {
        (bool ok, ) = token.call(abi.encodeWithSelector(0x23b872dd, from, to, value));
        require(ok);
    }

    function deposit(address tokenIn, uint256 amt) external {
        safeTransferFrom(tokenIn, msg.sender, address(this), amt);
    }
}

contract AsmEthSendHex {
    function deposit(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function payout(address to, uint256 amt) external {
        assembly {
            let ok := call(gas(), to, amt, 0x0, 0x0, 0, 0)
            if iszero(ok) { revert(0, 0) }
        }
    }

    function payoutWithPointer(address to, uint256 amt) external {
        assembly {
            let ok := call(gas(), to, amt, 0x80, 0, 0, 0)
            if iszero(ok) { revert(0, 0) }
        }
    }
}

contract AsmPointerOnly {
    function deposit(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function poke(uint256 off) external {
        assembly {
            let dest := 0x1111111111111111111111111111111111111111
            let ok := call(gas(), dest, 0, off, 0x44, 0, 0)
            if iszero(ok) { revert(0, 0) }
        }
    }
}

contract LowercaseParamHead {
    address public immutable exchange;

    constructor(address e) {
        exchange = e;
    }

    function deposit(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function _encode(uint256 x) internal pure returns (bytes memory) {
        return abi.encodePacked(x);
    }

    function swap(uint256 amount) external {
        bytes memory d = _encode(amount);
        (bool ok, ) = exchange.call(d);
        require(ok);
    }
}

// abi.encode pads a bytes4 to 32 bytes: this is not a transferFrom call even though the selector value appears first.
contract PlainEncodeHead {
    function deposit(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function poke(address token, address victim, uint256 amt) external {
        (bool ok, ) = token.call(abi.encode(bytes4(0x23b872dd), victim, address(this), amt));
        require(ok);
    }
}

// Only the one-argument overload is reachable from run(); the two-argument overload does the call but is never given tainted arguments.
contract TaintArity {
    function deposit(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function _go(bytes memory a) internal {
        a;
    }

    function _go(bytes memory a, uint256 x) internal {
        (bool ok, ) = address(this).call(a);
        x;
        require(ok);
    }

    function run(bytes calldata data) external {
        _go(data);
    }
}

// abi.encodeCall(transferFrom, (msg.sender, ...)) on an attacker-chosen token only moves the caller's own tokens.
contract EncodeCallSelfPull {
    function deposit(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function pullSelf(address token, uint256 amt) external {
        (bool ok, ) = token.call(abi.encodeCall(IERC20.transferFrom, (msg.sender, address(this), amt)));
        require(ok);
    }
}

// `return exchange == target` compares; it does not assign `exchange`.
contract ReturnComparison {
    address public immutable exchange;

    constructor(address e) {
        exchange = e;
    }

    function deposit(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function swap(address target, address victim, uint256 amt) external returns (bool) {
        (bool ok, ) = exchange.call(abi.encodeWithSelector(IERC20.transferFrom.selector, victim, address(this), amt));
        require(ok);
        return exchange == target;
    }
}

// Unnamed parameters are not variables called `address` or `payable`.
contract UnnamedParams {
    function deposit(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function hook(address, address payable, uint256 amount) external {
        (bool ok, ) = payable(address(this)).call(abi.encodeWithSelector(IERC20.transferFrom.selector, payable(address(0xdead)), address(this), amount));
        require(ok);
    }
}

// The hex literal 0x1f next to a parameter called x1f: the digits after 0x are part of the number.
contract HexLiteralVsParam {
    address public immutable exchange;

    constructor(address e) {
        exchange = e;
    }

    function deposit(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function swap(uint256 x1f) external {
        (bool ok, ) = exchange.call(abi.encodePacked(0x1f, x1f));
        require(ok);
    }
}

// A local helper with the name of a Permit2 method and a single argument.
contract PermitNameCollision {
    function permitTransferFrom(uint256 amount) internal pure {
        amount;
    }

    function permitTransferFrom(uint256 amount, uint256 deadline) internal pure {
        amount;
        deadline;
    }

    function deposit(uint256 amt) external pure {
        permitTransferFrom(amt);
        permitTransferFrom(amt, 1);
    }

    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// Pulling from a fixed treasury through a local is neither msg.sender nor a caller-supplied `from`.
contract TreasuryPull {
    address public immutable treasury;

    constructor(address t) {
        treasury = t;
    }

    function fund(address token, uint256 amt) external {
        address payer = treasury;
        IERC20(token).transferFrom(payer, address(this), amt);
    }

    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// abi.encodePacked() with no arguments is empty call data.
contract EmptyPacked {
    address public immutable exchange;

    constructor(address e) {
        exchange = e;
    }

    function deposit(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function ping() external {
        (bool ok, ) = exchange.call(abi.encodePacked());
        require(ok);
    }
}

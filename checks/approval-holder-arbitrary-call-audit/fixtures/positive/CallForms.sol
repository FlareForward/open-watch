// SPDX-License-Identifier: MIT
// EXPECT: UpgradeableLib.run, UpgradeableLib.runValue, LowerLib.run, UsingForUpperVar.run, Overloaded.execute, MsgDataTarget.exec, MsgDataFallback.fallback, MsgDataLocal.exec, SpacedValueBlock.exec, UsingForFileConstant.run
// Call forms: library receivers other than "Address", an upper-case state variable used through using-for, a same-arity overload declared after a harmless one, and calldata taken from msg.data (including a fallback with no parameters).
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

library AddressUpgradeable {
    function functionCall(address target, bytes memory data) internal returns (bytes memory) {
        (bool ok, bytes memory ret) = target.call(data);
        require(ok);
        return ret;
    }

    function functionCallWithValue(address target, bytes memory data, uint256 value) internal returns (bytes memory) {
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        require(ok);
        return ret;
    }
}

library addrlib {
    function functionCall(address target, bytes memory data) internal returns (bytes memory) {
        (bool ok, bytes memory ret) = target.call(data);
        require(ok);
        return ret;
    }
}

// A file-level constant is not a state variable of the contract: Impl.functionCall(data) is still the using-for form.
address constant Impl = 0x1111111111111111111111111111111111111111;

abstract contract Holder {
    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }
}

contract UpgradeableLib is Holder {
    function run(address target, bytes calldata data) external {
        AddressUpgradeable.functionCall(target, data);
    }

    function runValue(address target, bytes calldata data) external payable {
        AddressUpgradeable.functionCallWithValue(target, data, msg.value);
    }
}

contract LowerLib is Holder {
    function run(address target, bytes calldata data) external {
        addrlib.functionCall(target, data);
    }
}

// `Router` is an upper-case state variable, so Router.functionCall(data) is the using-for form on the target.
contract UsingForUpperVar is Holder {
    using AddressUpgradeable for address;

    address public immutable Router;

    constructor(address r) {
        Router = r;
    }

    function run(bytes calldata data) external {
        Router.functionCall(data);
    }
}

contract Overloaded is Holder {
    function execute(uint256 rounds, bytes calldata data) external {
        rounds;
        data;
    }

    function execute(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract MsgDataTarget is Holder {
    function exec(address target) external {
        (bool ok, ) = target.call(msg.data[36:]);
        require(ok);
    }
}

contract MsgDataFallback is Holder {
    address public immutable implementation;

    constructor(address i) {
        implementation = i;
    }

    fallback() external payable {
        (bool ok, ) = implementation.call(msg.data);
        require(ok);
    }
}

contract MsgDataLocal is Holder {
    address public immutable implementation;

    constructor(address i) {
        implementation = i;
    }

    function exec() external {
        bytes memory forwarded = msg.data;
        (bool ok, ) = implementation.call(forwarded);
        require(ok);
    }
}

// Formatting: whitespace between the value block and the argument list.
contract SpacedValueBlock is Holder {
    function exec(address target, bytes calldata data) external payable {
        (bool ok, ) = target.call{value: msg.value}
            (data);
        require(ok);
    }
}

contract UsingForFileConstant is Holder {
    using AddressUpgradeable for address;

    function run(bytes calldata data) external {
        Impl.functionCall(data);
    }
}

// SPDX-License-Identifier: MIT
// EXPECT: none
// The call input is a fixed word; caller values are written only outside the bytes the call reads.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract ScratchOutsideRead {
    mapping(address => bool) public allowedTargets;

    function deposit(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function bridge(address target, uint256 amount) external {
        require(allowedTargets[target], "target not allowed");
        bool ok;
        assembly {
            mstore(0x80, amount)
            mstore(0x00, 0xd0e30db000000000000000000000000000000000000000000000000000000000)
            ok := call(gas(), target, 0, 0x00, 0x04, 0, 0)
        }
        require(ok);
    }
}

contract ScratchBeforeRead {
    mapping(address => bool) public allowedTargets;

    function deposit(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function bridge(address target, uint256 amount) external {
        require(allowedTargets[target], "target not allowed");
        bool ok;
        assembly {
            mstore(0x00, amount)
            ok := call(gas(), target, 0, 0x80, 0x04, 0, 0)
        }
        require(ok);
    }
}

contract FreePointerUpdate {
    mapping(address => bool) public allowedTargets;

    function deposit(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function bridge(address target, uint256 amount) external {
        require(allowedTargets[target], "target not allowed");
        bool ok;
        assembly {
            mstore(0x00, 0xd0e30db000000000000000000000000000000000000000000000000000000000)
            mstore(0x40, add(0x80, amount))
            ok := call(gas(), target, 0, 0x00, 0x60, 0, 0)
        }
        require(ok);
    }
}

contract ConstantWord {
    mapping(address => bool) public allowedTargets;

    function deposit(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function bridge(address target, uint256 value) external {
        require(allowedTargets[target], "target not allowed");
        bool ok;
        assembly {
            let p := mload(0x40)
            mstore(p, 0xd0e30db000000000000000000000000000000000000000000000000000000000)
            ok := call(gas(), target, value, p, 4, 0, 0)
        }
        require(ok);
    }
}

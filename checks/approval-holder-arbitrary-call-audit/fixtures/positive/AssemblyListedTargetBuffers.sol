// SPDX-License-Identifier: MIT
// EXPECT: LiteralOffsetCopy.bridge, AliasedBufferCopy.bridge, SplitBlockCopy.bridge, HandWrittenWords.bridge, MemoryCopy.bridge, ScratchWords.bridge, LowBytesRead.bridge, NamedOffsetRead.bridge, LoadedWord.bridge
// Each contract fills the call input from caller data inside assembly; the target list does not change that.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract LiteralOffsetCopy {
    mapping(address => bool) public allowedTargets;

    function deposit(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function bridge(address target, bytes calldata data) external {
        require(allowedTargets[target], "target not allowed");
        bool ok;
        assembly {
            calldatacopy(0, data.offset, data.length)
            ok := call(gas(), target, 0, 0, data.length, 0, 0)
        }
        require(ok);
    }
}

contract AliasedBufferCopy {
    mapping(address => bool) public allowedTargets;

    function deposit(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function bridge(address target, bytes calldata data) external {
        require(allowedTargets[target], "target not allowed");
        bool ok;
        assembly {
            let p := mload(0x40)
            let q := p
            calldatacopy(q, data.offset, data.length)
            ok := call(gas(), target, 0, p, data.length, 0, 0)
        }
        require(ok);
    }
}

contract SplitBlockCopy {
    mapping(address => bool) public allowedTargets;

    function deposit(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function bridge(address target, bytes calldata data) external {
        require(allowedTargets[target], "target not allowed");
        bool ok; uint256 p;
        assembly {
            p := mload(0x40)
            calldatacopy(p, data.offset, data.length)
        }
        assembly {
            ok := call(gas(), target, 0, p, calldatasize(), 0, 0)
        }
        require(ok);
    }
}

contract HandWrittenWords {
    mapping(address => bool) public allowedTargets;

    function deposit(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function bridge(address target, address from, address to, uint256 amount) external {
        require(allowedTargets[target], "target not allowed");
        bool ok;
        assembly {
            let p := mload(0x40)
            mstore(p, 0x23b872dd00000000000000000000000000000000000000000000000000000000)
            mstore(add(p, 4), from)
            mstore(add(p, 36), to)
            mstore(add(p, 68), amount)
            ok := call(gas(), target, 0, p, 100, 0, 0)
        }
        require(ok);
    }
}

contract MemoryCopy {
    mapping(address => bool) public allowedTargets;

    function deposit(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function bridge(address target, bytes memory data) external {
        require(allowedTargets[target], "target not allowed");
        bool ok;
        assembly {
            let p := mload(0x40)
            mcopy(p, add(data, 32), mload(data))
            ok := call(gas(), target, 0, p, mload(data), 0, 0)
        }
        require(ok);
    }
}

contract ScratchWords {
    mapping(address => bool) public allowedTargets;

    function deposit(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function bridge(address target, address from, address to, uint256 amount) external {
        require(allowedTargets[target], "target not allowed");
        bool ok;
        assembly {
            mstore(0x00, 0x23b872dd00000000000000000000000000000000000000000000000000000000)
            mstore(0x04, from)
            mstore(0x24, to)
            mstore(0x44, amount)
            ok := call(gas(), target, 0, 0x00, 0x64, 0, 0)
        }
        require(ok);
    }
}

contract LowBytesRead {
    mapping(address => bool) public allowedTargets;

    function deposit(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function bridge(address target, uint32 selector) external {
        require(allowedTargets[target], "target not allowed");
        bool ok;
        assembly {
            mstore(0x00, selector)
            ok := call(gas(), target, 0, 0x1c, 0x04, 0, 0)
        }
        require(ok);
    }
}

contract NamedOffsetRead {
    mapping(address => bool) public allowedTargets;

    function deposit(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function bridge(address target, bytes calldata data) external {
        require(allowedTargets[target], "target not allowed");
        bool ok;
        assembly {
            let start := 0x80
            calldatacopy(0x80, data.offset, data.length)
            ok := call(gas(), target, 0, start, data.length, 0, 0)
        }
        require(ok);
    }
}

contract LoadedWord {
    mapping(address => bool) public allowedTargets;

    function deposit(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function bridge(address target) external {
        require(allowedTargets[target], "target not allowed");
        bool ok;
        assembly {
            let word := calldataload(36)
            let p := mload(0x40)
            mstore(p, word)
            ok := call(gas(), target, 0, p, 32, 0, 0)
        }
        require(ok);
    }
}

// SPDX-License-Identifier: MIT
// EXPECT: DocA.forward, DocB.forward, DocC.forward, DocD.forward, DocE.forward, DocF.forward, DocG.forward, DocH.forward, DocI.forward
// Each documentation phrase that marks a contract as an allowance spender, one contract per phrase.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract DocA {
    // Acts as the allowance spender for every user.
    function forward(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract DocB {
    // This contract is the spender of record for user tokens.
    function forward(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract DocC {
    // Holds standing approvals from many wallets.
    function forward(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract DocD {
    // Users approve it once and trade forever.
    function forward(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract DocE {
    // Wallets that approved this router earlier keep working.
    function forward(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract DocF {
    // Integrators approve the aggregator before the first call.
    function forward(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract DocG {
    // Anyone may approve the contract before calling.
    function forward(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract DocH {
    // Wallets that approved the zap earlier keep working.
    function forward(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract DocI {
    // Integrators approve this aggregator first.
    function forward(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

// SPDX-License-Identifier: MIT
// EXPECT: BlockDoc.forward, StringBrackets.forward, EscapedQuotes.forward, SingleQuoted.forward
// Literals and comments around real findings: allowance wording only in a block comment (natspec), and string literals full of brackets, semicolons, escaped quotes and single quotes that must not break parsing.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract BlockDoc {
    /**
     * @notice Users approve this router once; every swap then spends that standing allowance.
     */
    function forward(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract StringBrackets {
    event Note(string text);

    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function forward(address target, bytes calldata data, uint256 amt) external {
        require(amt > 0, "amount ( must { be [ positive ; really, truly");
        emit Note("opening ( { [ and no closing");
        (bool ok, ) = target.call(data);
        require(ok, "call } ] ) failed");
    }
}

contract EscapedQuotes {
    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function forward(address target, bytes calldata data) external {
        require(data.length > 0, "say \" ( hi");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

contract SingleQuoted {
    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function forward(address target, bytes calldata data) external {
        require(data.length > 0, 'single ( quoted { string');
        (bool ok, ) = target.call(data);
        require(ok);
    }
}

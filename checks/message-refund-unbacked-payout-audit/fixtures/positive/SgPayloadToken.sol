// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: MRU-001 SgPayloadToken.sgReceive

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract SgPayloadToken {
    address public router;
    IERC20 public asset;

    function sgReceive(uint16, bytes memory, uint256, address token, uint256 amountLD, bytes memory payload) external {
        require(msg.sender == router);
        (address tok, uint256 amt, address to) = abi.decode(payload, (address, uint256, address));
        IERC20(tok).transfer(to, amt);
    }
}

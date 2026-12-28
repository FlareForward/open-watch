// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: none

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract SgRecordDelivered {
    address public router;
    mapping(address => uint256) public deposits;

    function sgReceive(uint16, bytes memory, uint256, address token, uint256 amountLD, bytes memory payload) external {
        require(msg.sender == router);
        address to = abi.decode(payload, (address));
        deposits[to] += amountLD;
        uint256 wanted = abi.decode(payload, (uint256));
        require(wanted <= deposits[to]);
        IERC20(token).transfer(to, wanted);
    }
}

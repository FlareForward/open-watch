// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: none

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract SgDelivered {
    address public router;
    IERC20 public asset;

    function sgReceive(uint16, bytes memory, uint256, address token, uint256 amountLD, bytes memory payload) external {
        require(msg.sender == router);
        address to = abi.decode(payload, (address));
        uint256 net = amountLD - amountLD / 100;
        IERC20(token).transfer(to, net);
        _send(token, to, amountLD);
    }

    function _send(address t, address to, uint256 a) internal {
        IERC20(t).transfer(to, a);
    }
}

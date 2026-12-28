// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: MRU-001 OftHookChecked.onOFTReceived

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract OftHookChecked {
    address public oft;

    function onOFTReceived(uint16, bytes calldata, uint64, bytes32, uint256 _amount, bytes calldata _payload) external {
        require(msg.sender == oft);
        (address token, address to) = abi.decode(_payload, (address, address));
        IERC20(token).transfer(to, _amount);
    }
}

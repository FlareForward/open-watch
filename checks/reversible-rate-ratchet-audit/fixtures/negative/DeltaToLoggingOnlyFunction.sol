// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IRateSource { function rate() external view returns (uint256); }
contract DeltaToLoggingOnlyFunction {
    IRateSource public src;
    uint256 public hw;
    event Moved(address who, uint256 by);
    function _note(uint256 by) internal { emit Moved(msg.sender, by); }
    function observe() external {
        uint256 o = hw;
        uint256 r = src.rate();
        hw = r > hw ? r : hw;
        _note(hw - o);
    }
}

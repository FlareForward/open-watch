// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IStateWritingRate { function rate() external view returns (uint256); }
contract DeltaToStateWritingUserFn {
    IStateWritingRate public src;
    uint256 public highWater;
    mapping(address => uint256) public credit;
    event Moved(address who, uint256 by);
    function _note(uint256 by) internal {
        credit[msg.sender] += by;
        emit Moved(msg.sender, by);
    }
    function observe() external {
        uint256 oldHighWater = highWater;
        uint256 current = src.rate();
        highWater = current > highWater ? current : highWater;
        _note(highWater - oldHighWater);
    }
}


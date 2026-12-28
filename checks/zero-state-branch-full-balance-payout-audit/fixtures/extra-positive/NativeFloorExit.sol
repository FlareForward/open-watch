// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract NativeFloorExit {
    uint256 public reserveGauge;
    uint256 public payoutFloor;

    receive() external payable {}

    function setGauge(uint256 nextGauge) external {
        reserveGauge = nextGauge;
    }

    function exit(uint256 weight, address payable recipient) external {
        _exit(weight, recipient);
    }

    function _exit(uint256 weight, address payable recipient) internal {
        if (reserveGauge <= payoutFloor) {
            (bool sent,) = recipient.call{value: address(this).balance}("");
            require(sent, "native transfer failed");
            return;
        }

        (bool sent,) = recipient.call{value: weight}("");
        require(sent, "native transfer failed");
    }
}

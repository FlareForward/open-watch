// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract KeeperWithoutProofs {
    address public keeper;
    uint256 public executions;

    function execute(bytes calldata data) external {
        require(msg.sender == keeper, "keeper only");
        executions += data.length;
    }
}

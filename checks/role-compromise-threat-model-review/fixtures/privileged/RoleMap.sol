// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract RoleMap {
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");
    address public treasury;
    uint256 public value;

    modifier onlyRole(bytes32) {
        _;
    }

    modifier onlyKeeper() {
        _;
    }

    function setValue(uint256 newValue) external onlyRole(GUARDIAN_ROLE) {
        value = newValue;
    }

    function pause() public onlyKeeper {
        value = 0;
    }

    function sweep() external {
        require(msg.sender == treasury, "treasury only");
        value = 0;
    }

    function deposit() external payable {
        value += msg.value;
    }

    function readValue() external view returns (uint256) {
        return value;
    }
}

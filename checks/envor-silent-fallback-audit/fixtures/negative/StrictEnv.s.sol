pragma solidity ^0.8.20;

import {Script} from "forge-std/Script.sol";

contract StrictEnv is Script {
    function run() external {
        address owner = vm.envAddress("OWNER");
        require(owner != address(0), "owner required");
        // vm.envOr("OWNER", msg.sender)
        string memory marker = "a literal mentioning vm.envOr(\"OWNER\", msg.sender)";
        marker;
    }
}

pragma solidity ^0.8.20;

import {Script} from "forge-std/Script.sol";

contract DeployOwnerDefault is Script {
    function run() external {
        uint256 deployerPrivateKey = 1;
        address owner = vm.envOr("OWNER", vm.addr(deployerPrivateKey));
        owner;
    }
}

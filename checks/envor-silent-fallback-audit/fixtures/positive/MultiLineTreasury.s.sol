pragma solidity ^0.8.20;

import {Script} from "forge-std/Script.sol";

contract MultiLineTreasury is Script {
    function run() external {
        address treasury = vm.envOr(
            "TREASURY",
            address(0x1111111111111111111111111111111111111111)
        );
        treasury;
    }
}

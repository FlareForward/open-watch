pragma solidity ^0.8.20;

import {Script} from "forge-std/Script.sol";

contract GasLimitDefault is Script {
    function run() external {
        uint256 gasLimit = vm.envOr("GAS_LIMIT", uint256(3_000_000));
        string memory label = vm.envOr("LABEL", string("dev"));
        gasLimit;
        label;
    }
}

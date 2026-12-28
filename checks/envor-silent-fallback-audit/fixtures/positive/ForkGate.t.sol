pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";

contract ForkGate is Test {
    function testInlineForkGate() external {
        if (!vm.envOr("RUN_FORK", false)) return;
    }

    function testVariableForkGate() external {
        bool integrationEnabled = vm.envOr("ENABLE_INTEGRATION", false);
        if (!integrationEnabled) {
            vm.skip(true);
        }
    }
}

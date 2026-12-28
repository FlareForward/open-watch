// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IStructProbe { function sample() external view returns (uint256); }

contract StructGuardNested {
    struct Ledger { uint256 checkpoint; uint256 credit; }
    IStructProbe public probe;
    Ledger internal ledger;
    uint256 public units;

    function settle() external {
        uint256 oldValue = ledger.checkpoint;
        uint256 observed = probe.sample();
        {
            if (observed >= ledger.checkpoint) {
                { ledger.checkpoint = observed; }
            }
        }
        ledger.credit += (ledger.checkpoint - oldValue) * units / 1e18;
    }
}

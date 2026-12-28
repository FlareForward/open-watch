pragma solidity ^0.8.20;

import "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

interface ManagerLike {
    function moveSAFE(uint safe, address dst) external;
}

/// @notice DSProxy-style helper intended for delegatecall through proxy.execute.
contract UUPSProxyActions is UUPSUpgradeable {
    function moveSAFE(address manager, uint safe, address dst) external {
        ManagerLike(manager).moveSAFE(safe, dst);
    }
}

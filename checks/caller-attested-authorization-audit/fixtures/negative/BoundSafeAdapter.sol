// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface ISafe {
    function isModuleEnabled(address module) external view returns (bool);
    function execTransactionFromModule(address to, uint256 value, bytes calldata data, uint8 operation)
        external
        returns (bool success);
}

contract BoundSafeAdapter {
    error ModuleNotEnabled();
    error SafeNotBound();
    error RouterCallFailed();

    mapping(address => bool) public boundSafes;
    bytes4 internal constant SAFE_MODULE_EXEC_SELECTOR = ISafe.execTransactionFromModule.selector;

    function registerSafe(address safe) external {
        if (!ISafe(safe).isModuleEnabled(address(this))) revert ModuleNotEnabled();
        boundSafes[safe] = true;
    }

    function execute(address router, bytes calldata data) external payable returns (bytes memory result) {
        if (!boundSafes[msg.sender]) revert SafeNotBound();
        if (!ISafe(msg.sender).isModuleEnabled(address(this))) revert ModuleNotEnabled();

        (bool ok, bytes memory ret) = router.call{value: msg.value}(data);
        if (!ok) revert RouterCallFailed();
        return ret;
    }

    function moduleExecSelector() external pure returns (bytes4) {
        return SAFE_MODULE_EXEC_SELECTOR;
    }
}

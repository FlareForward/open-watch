pragma solidity ^0.8.20;

contract StructHelperAccounting {
    struct AccountState {
        uint256 balance;
        uint256 shortfall;
        uint256 timestamp;
    }

    function readAccount(bytes memory response) internal pure returns (uint256) {
        AccountState memory state = abi.decode(response, (AccountState));
        return assetSide(state);
    }

    function assetSide(AccountState memory state) internal pure returns (uint256) {
        return state.balance;
    }

    function surplus(bytes memory response) external pure returns (uint256) {
        return readAccount(response);
    }
}


// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: MRU-002 AxelarChainOnly._executeWithToken

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract AxelarChainOnly {
    IERC20 public asset;
    bytes32 public trustedHash;

    function _executeWithToken(bytes32, string calldata sourceChain, string calldata sourceAddress, bytes calldata payload, string calldata, uint256) internal {
        require(keccak256(bytes(sourceChain)) == trustedHash);
        (address to, uint256 amount) = abi.decode(payload, (address, uint256));
        asset.transfer(to, amount);
    }
}

// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: none

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract AxelarExternal {
    IERC20 public asset;
    bytes32 public trustedHash;

    function executeWithToken(bytes32, string calldata sourceChain, string calldata sourceAddress, bytes calldata payload, string calldata, uint256) external {
        require(keccak256(bytes(sourceAddress)) == trustedHash);
        (address to, uint256 amount) = abi.decode(payload, (address, uint256));
        asset.transfer(to, amount);
    }
}

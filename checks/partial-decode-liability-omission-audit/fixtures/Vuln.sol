// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
library PrecompileReader {
    function suppliedBalance(address account, uint64 token) internal view returns (uint64 supplied) {
        (bool ok, bytes memory res) = address(0x811).staticcall(abi.encode(account, token));
        require(ok, "read");
        (,,, supplied) = abi.decode(res, (uint64, uint64, uint64, uint64));
    }
}
contract Accountant {
    address public account;
    uint256 public totalSupply;
    function _readL1Backing() internal view returns (int256 total) {
        total += int256(uint256(PrecompileReader.suppliedBalance(account, 0)));
    }
    function surplus() public view returns (int256) { return _readL1Backing() - int256(totalSupply); }
}

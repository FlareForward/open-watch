// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract SplitVrsHelperReplay {
    address public governor;
    mapping(address => uint256) public allotments;

    constructor(address governor_) {
        governor = governor_;
    }

    function grantByVoucher(
        address receiver,
        uint256 shares,
        uint8 sigV,
        bytes32 sigR,
        bytes32 sigS
    ) external {
        bytes32 voucher = keccak256(abi.encodePacked(address(this), receiver, shares));
        address recoveredGovernor = _restoreGovernor(voucher, sigV, sigR, sigS);
        require(recoveredGovernor == governor, "bad voucher");
        allotments[receiver] += shares;
    }

    function _restoreGovernor(bytes32, uint8, bytes32, bytes32) internal view returns (address) {
        return governor;
    }
}

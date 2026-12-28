// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

library VoucherECDSA {
    function recover(bytes32 payloadHash, uint8 v, bytes32 r, bytes32 s) internal pure returns (address) {
        return ecrecover(payloadHash, v, r, s);
    }
}

contract RelayVoucherReplay {
    using VoucherECDSA for bytes32;

    address public oracle;
    mapping(bytes32 => uint256) public releases;

    constructor(address oracle_) {
        oracle = oracle_;
    }

    function settleTicket(
        bytes32 ticketId,
        address recipient,
        uint256 units,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        bytes32 approvalHash = keccak256(abi.encode(ticketId, recipient, units, address(this)));
        address witness = approvalHash.recover(v, r, s);
        require(witness == oracle, "bad witness");

        releases[ticketId] = units;
    }
}

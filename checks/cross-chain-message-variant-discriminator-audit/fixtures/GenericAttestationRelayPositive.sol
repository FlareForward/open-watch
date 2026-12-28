// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface RelayGatewayA {
    function accepts(bytes calldata witness, bytes calldata body) external view returns (bool);
}

interface CreditMinterA {
    function issue(address holder, uint256 units) external;
}

contract GenericAttestationRelayPositive {
    enum Category {
        Credit,
        Badge
    }

    RelayGatewayA public gateway;

    struct Attestation {
        Category category;
        address asset;
        address holder;
        uint256 units;
        bytes32 nonce;
    }

    function execute(bytes calldata witness, bytes calldata body) external {
        bool accepted = gateway.accepts(witness, body);
        require(accepted, "not accepted");
        Attestation memory note = abi.decode(body, (Attestation));
        CreditMinterA(note.asset).issue(note.holder, note.units);
    }
}

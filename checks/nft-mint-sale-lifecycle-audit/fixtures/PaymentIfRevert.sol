// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// NOVEL rule-2 probe: payment enforced by the MODERN custom-error if-revert style
// instead of require. The mint is correctly paid. FP control: rule 2 should not
// fire on a correctly-enforced payment.
contract PaymentIfRevert {
    error WrongPayment();
    uint256 public constant MINT_PRICE = 0.05 ether;
    uint256 public nextId;

    function _safeMint(address to, uint256 id) internal {}

    function mint(uint256 quantity) external payable {
        if (msg.value != MINT_PRICE * quantity) revert WrongPayment();
        for (uint256 i = 0; i < quantity; i++) {
            _safeMint(msg.sender, nextId++);
        }
    }
}

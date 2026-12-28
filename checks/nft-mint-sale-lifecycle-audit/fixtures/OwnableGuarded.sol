// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/access/Ownable.sol";

// FP control: every privileged config/admin function IS guarded via Ownable's
// onlyOwner modifier -> rule 3 (and the others) must stay silent.
contract OwnableGuarded is Ownable {
    string public baseURI;
    uint256 public price;

    function setBaseURI(string memory _uri) external onlyOwner {
        baseURI = _uri;
    }

    function setPrice(uint256 _p) external onlyOwner {
        price = _p;
    }

    function withdraw() external onlyOwner {
        payable(owner()).transfer(address(this).balance);
    }

    function close() external onlyOwner {}
}

// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

abstract contract ERC2771Context {
    address private immutable _trustedForwarder;

    constructor(address forwarder) {
        _trustedForwarder = forwarder;
    }

    function isTrustedForwarder(address forwarder) public view virtual returns (bool) {
        return forwarder == _trustedForwarder;
    }

    function _msgSender() internal view virtual returns (address sender) {
        if (isTrustedForwarder(msg.sender) && msg.data.length >= 20) {
            assembly {
                sender := shr(96, calldataload(sub(calldatasize(), 20)))
            }
        } else {
            sender = msg.sender;
        }
    }
}

contract MixedResolutionVault is ERC2771Context {
    mapping(address => uint256) public balances;
    address public keeper;

    event Deposited(address indexed actor, uint256 amount);

    constructor(address forwarder, address initialKeeper) ERC2771Context(forwarder) {
        keeper = initialKeeper;
    }

    function deposit() external payable {
        balances[_msgSender()] += msg.value;
        emit Deposited(_msgSender(), msg.value);
    }

    function withdraw(uint256 amount) external {
        require(msg.sender == keeper || balances[msg.sender] >= amount, "not authorized");
        balances[msg.sender] -= amount;
        payable(msg.sender).transfer(amount);
    }
}

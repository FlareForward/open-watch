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

contract ConsistentContextVault is ERC2771Context {
    mapping(address => uint256) public balances;
    address public keeper;

    event Deposited(address indexed actor, uint256 amount);

    constructor(address forwarder, address initialKeeper) ERC2771Context(forwarder) {
        keeper = initialKeeper;
    }

    function deposit() external payable {
        address actor = _msgSender();
        balances[actor] += msg.value;
        emit Deposited(actor, msg.value);
    }

    function withdraw(uint256 amount) external {
        address actor = _msgSender();
        require(actor == keeper || balances[actor] >= amount, "not authorized");
        balances[actor] -= amount;
        payable(actor).transfer(amount);
    }
}

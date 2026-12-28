// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

abstract contract ERC2771Context {
    address public immutable trustedForwarder;

    constructor(address forwarder) {
        trustedForwarder = forwarder;
    }

    function isTrustedForwarder(address forwarder) public view virtual returns (bool) {
        return forwarder == trustedForwarder;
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

contract ForwarderCheckOnlyVault is ERC2771Context {
    mapping(address => uint256) public credits;
    address public custodian;

    event Credited(address indexed actor, uint256 amount);

    constructor(address forwarder, address initialCustodian) ERC2771Context(forwarder) {
        custodian = initialCustodian;
    }

    function forwarderStatus() external view returns (bool) {
        return isTrustedForwarder(msg.sender) || msg.sender == trustedForwarder;
    }

    function credit() external payable {
        address actor = _msgSender();
        credits[actor] += msg.value;
        emit Credited(actor, msg.value);
    }

    function refund(uint256 amount) external {
        address actor = _msgSender();
        require(actor == custodian || credits[actor] >= amount, "not authorized");
        credits[actor] -= amount;
        payable(actor).transfer(amount);
    }
}

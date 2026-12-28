// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract RelayAccountBook {
    mapping(address => uint256) internal units;
    address public controller;
    address public relayEndpoint;

    event Routed(address indexed principal, uint256 value);

    constructor(address endpoint, address admin) {
        relayEndpoint = endpoint;
        controller = admin;
    }

    function isTrustedForwarder(address forwarder) public view returns (bool) {
        return forwarder == relayEndpoint;
    }

    function _realSender() internal view returns (address signer) {
        if (isTrustedForwarder(msg.sender) && msg.data.length >= 20) {
            assembly {
                signer := shr(96, calldataload(sub(calldatasize(), 20)))
            }
        } else {
            signer = msg.sender;
        }
    }

    function routeValue() external payable {
        units[_realSender()] += msg.value;
        emit Routed(_realSender(), msg.value);
    }

    function returnValue(uint256 amount) external {
        require(msg.sender == controller || units[msg.sender] >= amount, "not authorized");
        units[msg.sender] -= amount;
        (bool ok, ) = payable(msg.sender).call{value: amount}("");
        require(ok, "refund failed");
    }
}

// SPDX-License-Identifier: MIT
// EXPECT: none
// Only the target varies, and it must be on a list: the call data is written by the contract.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}
interface IHarvest { function harvest() external; }
interface ISet { function contains(address t) external view returns (bool); }

contract FixedDataListRouter {
    mapping(address => bool) public allowedTargets;
    ISet public registry;

    function deposit(IERC20 token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }

    function poke(address target) external {
        require(allowedTargets[target], "target not allowed");
        (bool ok, ) = target.call(abi.encodeWithSelector(IHarvest.harvest.selector));
        require(ok);
    }

    function pokeListed(address target) external {
        require(allowedTargets[target], "target not allowed");
        bytes memory payload = abi.encodeWithSelector(IHarvest.harvest.selector);
        bool ok;
        assembly { ok := call(gas(), target, 0, add(payload, 32), mload(payload), 0, 0) }
        require(ok);
    }

    function pokeRegistered(address target) external {
        require(registry.contains(target), "target not allowed");
        bytes memory payload = abi.encodeWithSelector(IHarvest.harvest.selector);
        bool ok;
        assembly { ok := call(gas(), target, 0, add(payload, 32), mload(payload), 0, 0) }
        require(ok);
    }
}

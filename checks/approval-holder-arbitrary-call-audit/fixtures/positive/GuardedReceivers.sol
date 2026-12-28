// SPDX-License-Identifier: MIT
// EXPECT: GuardedReceivers.viaPayable, GuardedReceivers.viaAddress, GuardedReceivers.viaSpacedCast, GuardedReceivers.viaChain, GuardedReceivers.viaNested, GuardedReceivers.viaSpacedValueBlock
// Expected because an approved-target list does not clear caller-written call data.
// The guard names the target and the call spells the same target differently: payable(target), address(target), a member chain split over several lines, a nested array element, and a receiver with whitespace before the argument list.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

abstract contract Holder {
    mapping(address => bool) public allowedTargets;

    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }
}

contract GuardedReceivers is Holder {
    struct Job {
        address target;
        bytes data;
    }

    function viaPayable(address target, bytes calldata data) external payable {
        require(allowedTargets[target], "target");
        (bool ok, ) = payable(target).call{value: msg.value}(data);
        require(ok);
    }

    function viaAddress(address target, bytes calldata data) external {
        require(allowedTargets[target], "target");
        (bool ok, ) = address(target).call(data);
        require(ok);
    }

    function viaSpacedCast(address target, bytes calldata data) external {
        require(allowedTargets[target], "target");
        (bool ok, ) = payable  (target)
            .call{value: 1}(data);
        require(ok);
    }

    function viaChain(Job calldata job) external {
        require(allowedTargets[job.target], "target");
        (bool ok, ) = job
            .target
            .call(job.data);
        require(ok);
    }

    function viaNested(address[][] calldata groups, uint256 i, uint256 j, bytes calldata data) external {
        require(allowedTargets[groups[i][j]], "target");
        (bool ok, ) = groups[i][j].call(data);
        require(ok);
    }

    function viaSpacedValueBlock(address target, bytes calldata data) external payable {
        require(allowedTargets[target], "target");
        (bool ok, ) = target.call{value: msg.value}
            (data);
        require(ok);
    }
}

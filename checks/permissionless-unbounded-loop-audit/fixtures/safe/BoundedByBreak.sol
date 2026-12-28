// SPDX-License-Identifier: MIT
pragma solidity 0.8.34;

/// Unbounded-looking condition, but a caller-supplied budget breaks out.
contract BoundedByBreak {
    address[] private queue;
    uint256 private head;
    mapping(address => bool) public processed;

    function join() external {
        queue.push(msg.sender);
    }

    function process(uint256 budget) external {
        uint256 done;
        while (head < queue.length) {
            processed[queue[head]] = true;
            head++;
            done++;
            if (done >= budget) {
                break;
            }
        }
    }
}

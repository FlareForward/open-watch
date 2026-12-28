// SPDX-License-Identifier: MIT
pragma solidity 0.8.34;

/// Mirrors a production request queue before its bounded fix was found by an external audit.
contract UnboundedQueueFund {
    struct Request { address owner; uint256 escrowedRemaining; }

    Request[] private _requests;
    uint256 private _headIndex;
    uint256 public totalUnfunded;
    address public vault;

    /// Permissionless: anyone can add an entry, at any size, as many times as they like.
    function initiate(uint256 amount) external returns (uint256 position) {
        position = _requests.length + 1;
        _requests.push(Request({owner: msg.sender, escrowedRemaining: amount}));
        totalUnfunded += amount;
    }

    /// VULNERABLE: loops until the supplied value is exhausted, one storage write per crossed
    /// request, with no cap. Enough dust entries make this exceed the block gas limit forever.
    function fund() external payable {
        require(msg.sender == vault, "only vault");
        uint256 remaining = msg.value;
        while (remaining != 0) {
            Request storage request = _requests[_headIndex];
            uint256 allocated = request.escrowedRemaining < remaining ? request.escrowedRemaining : remaining;
            request.escrowedRemaining -= allocated;
            remaining -= allocated;
            if (request.escrowedRemaining == 0) {
                _headIndex++;
            }
        }
    }
}

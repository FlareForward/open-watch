// SPDX-License-Identifier: MIT
pragma solidity 0.8.34;

/// The bounded fix: caller supplies a hard cap on iterations.
contract BoundedByParam {
    struct Request { address owner; uint256 escrowedRemaining; }
    Request[] private _requests;
    uint256 private _headIndex;
    address public vault;

    function initiate(uint256 amount) external returns (uint256) {
        _requests.push(Request({owner: msg.sender, escrowedRemaining: amount}));
        return _requests.length;
    }

    function fund(uint256 maxRequests) external payable returns (uint256 allocatedTotal) {
        require(msg.sender == vault, "only vault");
        uint256 remaining = msg.value;
        uint256 written;
        while (remaining != 0 && written < maxRequests) {
            Request storage request = _requests[_headIndex];
            uint256 allocated = request.escrowedRemaining < remaining ? request.escrowedRemaining : remaining;
            request.escrowedRemaining -= allocated;
            remaining -= allocated;
            allocatedTotal += allocated;
            written++;
            if (request.escrowedRemaining == 0) {
                _headIndex++;
            }
        }
    }
}

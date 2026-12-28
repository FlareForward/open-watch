// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface EndorsementOracleC {
    function endorses(bytes calldata message) external view returns (bool);
}

interface ReleaseRailC {
    function release(address recipient, uint256 amount) external;
}

contract EndorsesVerifierPositive {
    enum MessageKind {
        Mint,
        Withdraw
    }

    EndorsementOracleC public oracle;

    struct Message {
        MessageKind kind;
        address asset;
        address recipient;
        uint256 amount;
    }

    function consume(bytes calldata message) external {
        require(oracle.endorses(message), "not endorsed");
        Message memory decoded = abi.decode(message, (Message));
        ReleaseRailC(decoded.asset).release(decoded.recipient, decoded.amount);
    }
}

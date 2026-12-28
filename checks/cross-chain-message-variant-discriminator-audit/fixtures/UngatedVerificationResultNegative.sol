// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface PassiveOracleC {
    function endorses(bytes calldata body) external view returns (bool);
}

interface PassiveRailC {
    function release(address recipient, uint256 amount) external;
}

contract UngatedVerificationResultNegative {
    enum BodyKind {
        Primary,
        Side
    }

    PassiveOracleC public oracle;

    struct Body {
        BodyKind kind;
        address asset;
        address recipient;
        uint256 amount;
    }

    function consume(bytes calldata body) external {
        oracle.endorses(body);
        Body memory decoded = abi.decode(body, (Body));
        PassiveRailC(decoded.asset).release(decoded.recipient, decoded.amount);
    }
}

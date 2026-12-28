// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ManualOracleA {
    function attests(bytes calldata stamp, bytes calldata frame) external view returns (bool);
}

interface PayoutRailA {
    function move(address payee, uint256 amount) external;
}

contract ManualSliceParsingPositive {
    ManualOracleA public oracle;

    error BadAttestation();

    function settle(bytes calldata stamp, bytes calldata frame) external {
        if (!oracle.attests(stamp, frame)) {
            revert BadAttestation();
        }

        uint8 version = uint8(frame[0]);
        address asset = address(bytes20(frame[1:21]));
        address payee = address(bytes20(frame[21:41]));
        uint256 amount = uint256(bytes32(frame[41:73]));

        PayoutRailA(asset).move(payee, amount);
    }
}

// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface InfoProofB {
    function confirms(bytes calldata proof, bytes calldata notice) external view returns (bool);
}

interface BridgeAssetD {
    function release(address recipient, uint256 amount) external;
}

contract InformationalFlagsNegative {
    uint8 public constant DISPLAY_ONLY = 1;

    InfoProofB public authenticator;
    address public vaultAsset;
    mapping(address => uint256) public credits;

    event NoticeLogged(uint8 flags, address recipient, uint256 amount);

    struct Notice {
        uint8 flags;
        address asset;
        address recipient;
        uint256 amount;
    }

    function logAndWithdraw(bytes calldata proof, bytes calldata notice) external {
        require(authenticator.confirms(proof, notice), "not confirmed");
        Notice memory decoded = abi.decode(notice, (Notice));
        emit NoticeLogged(decoded.flags, decoded.recipient, decoded.amount);

        uint256 owed = credits[msg.sender];
        credits[msg.sender] = 0;
        BridgeAssetD(vaultAsset).release(msg.sender, owed);
    }
}

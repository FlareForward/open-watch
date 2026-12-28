// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: MRU-001 CatchRefund.lzCompose

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract CatchRefund {
    address public endpoint;
    struct Payload { address oApp; address tokenIn; address user; }

    function lzCompose(address _oApp, bytes32, bytes calldata _message, address, bytes calldata) external payable {
        require(msg.sender == endpoint, "!Auth");
        uint256 amountLD = Codec.amountLD(_message);
        Payload memory p = abi.decode(Codec.composeMsg(_message), (Payload));
        require(_oApp == p.oApp, "Invalid oApp");
        try this.work(p.tokenIn, amountLD) returns (uint256) {
        } catch (bytes memory) {
            IERC20(p.tokenIn).transfer(p.user, amountLD);
        }
    }

    function work(address, uint256 a) external pure returns (uint256) { return a; }
}

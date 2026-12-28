pragma solidity ^0.8.20;
interface IVerifier { function attests(bytes32 root, bytes calldata blob) external view returns (bool); }
contract SliceRouter {
    IVerifier public checker; bytes32 public root;
    uint8 constant LANE_SUPPLEMENTAL = 2;
    function settleClaim(bytes calldata blob) external {
        require(checker.attests(root, blob), "bad");
        uint8 lane; address payee; uint256 amt;
        assembly { lane := byte(0, calldataload(blob.offset)) payee := calldataload(add(blob.offset,1)) amt := calldataload(add(blob.offset,33)) }
        (bool ok,) = payee.call{value: amt}(""); require(ok, "fail");
    }
}

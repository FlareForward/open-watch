pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); }
contract UnrelatedConst {
    mapping(address=>uint256) public reserveOf; uint256 public totalSupply;
    function poke() external {
        uint256 z = reserveOf[msg.sender] * 7 / totalSupply;   // multiplier is a literal, no amount flows to mint
        IERC20(msg.sender).transferFrom(msg.sender, address(this), z);
        _mint(msg.sender, 1);
    }
    function _mint(address to, uint256 amt) internal {}
}

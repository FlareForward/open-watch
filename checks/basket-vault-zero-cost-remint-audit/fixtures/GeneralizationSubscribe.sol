pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); }
contract PortfolioPool {
    address[] public legs;
    mapping(address => uint256) public reserveOf;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    function subscribe(uint256 quantaOut) external {
        for (uint256 k = 0; k < legs.length; k++) {
            uint256 owed = reserveOf[legs[k]] * quantaOut / totalSupply;   // rounds to 0 when supply ~0
            IERC20(legs[k]).transferFrom(msg.sender, address(this), owed);
            reserveOf[legs[k]] += owed;
        }
        totalSupply += quantaOut;
        balanceOf[msg.sender] += quantaOut;
        _mint(msg.sender, quantaOut);
    }
    function _mint(address to, uint256 amt) internal { }
}

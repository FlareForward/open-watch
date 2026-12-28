// EXPECT: none
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); function approve(address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }
contract R {
  function _pullS(address token, uint256 amt) internal { (bool ok,) = token.call(abi.encodeWithSelector(0x23b872dd, msg.sender, address(this), amt)); require(ok); }
  function _pull(address token, uint256 amt) internal {
    assembly {
      let m := mload(0x40)
      mstore(m, 0x23b872dd00000000000000000000000000000000000000000000000000000000)
      mstore(add(m, 4), caller())
      mstore(add(m, 36), address())
      mstore(add(m, 68), amt)
      if iszero(call(gas(), token, 0, m, 100, 0, 32)) { revert(0, 0) }
    }
  }
  function deposit(address token, uint256 amt) external { _pullS(token, amt); IERC20(token).transferFrom(msg.sender, address(this), 0); }
}

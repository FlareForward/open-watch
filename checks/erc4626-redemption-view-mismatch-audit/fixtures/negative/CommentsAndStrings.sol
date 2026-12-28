pragma solidity ^0.8.24;

contract DocumentationOnly {
    string internal constant NOTE = "vault.convertToAssets(vault.balanceOf(address(this)))";

    function realAssets() external pure returns (uint256) {
        // return vault.convertToAssets(vault.balanceOf(address(this)));
        /*
           convertToAssets(
               balanceOf(address(this))
           )
        */
        return 7;
    }
}

// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IRoute {
    function getReserves() external view returns (uint112 a, uint112 b, uint32 t);
}

interface ICoin {
    function transfer(address to, uint256 amt) external returns (bool);
}

contract VaultBox {
    IRoute public route;
    ICoin public coin;
    mapping(address => uint256) public units;
    mapping(address => uint256) public used;

    constructor(IRoute r, ICoin c) {
        route = r;
        coin = c;
    }

    function add(uint256 n) external {
        units[msg.sender] += n;
    }

    function take(uint256 n) external {
        (uint112 a, uint112 b,) = route.getReserves();
        uint256 cap = units[msg.sender] * uint256(b) / uint256(a);
        uint256 lim = cap / 3;
        require(used[msg.sender] + n <= lim, "no");
        used[msg.sender] += n;
        coin.transfer(msg.sender, n);
    }
}

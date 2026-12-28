pragma solidity ^0.8.20;

interface ManagerLike {
    function allowSAFE(uint safe, address dst) external;
}

contract ProxyGuardBase {
    address private immutable __self = address(this);

    modifier onlyProxy() {
        require(address(this) != __self, "Function must be called through delegatecall");
        _;
    }
}

contract LocalProxyActions is ProxyGuardBase {
    function allowSAFE(address manager, uint safe, address dst) external {
        ManagerLike(manager).allowSAFE(safe, dst);
    }
}

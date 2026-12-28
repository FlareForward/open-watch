// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface INumericMember {
    function sample(address key) external view returns (uint256);
}

contract HelperQuorum {
    INumericMember[] internal nodes;

    function _validate(uint256 n, uint256 lo, uint256 hi) internal pure {
        require(n >= 3, "q");
        require(hi - lo <= lo / 8, "d");
    }

    function aggregate(address key) external view returns (uint256 sum) {
        uint256 lo = type(uint256).max;
        uint256 hi;
        for (uint256 i; i < nodes.length; ++i) {
            uint256 x = nodes[i].sample(key);
            sum += x;
            if (x < lo) lo = x;
            if (x > hi) hi = x;
        }
        _validate(nodes.length, lo, hi);
        return sum / nodes.length;
    }
}

contract ModifierQuorum {
    INumericMember[] internal nodes;

    modifier bounded() {
        require(nodes.length >= 3, "q");
        uint256 a = nodes[0].sample(address(0));
        uint256 b = nodes[1].sample(address(0));
        require(a >= b ? a - b <= b / 8 : b - a <= a / 8, "d");
        _;
    }

    function aggregate(address key) external view bounded returns (uint256 sum) {
        for (uint256 i; i < nodes.length; ++i) sum += nodes[i].sample(key);
        return sum / nodes.length;
    }
}

abstract contract InheritedQuorumBase {
    INumericMember[] internal witnesses;

    function _validate(uint256 n, uint256 lo, uint256 hi) internal pure {
        require(n >= 2, "q");
        require(hi - lo <= lo / 7, "d");
    }
}

contract InheritedQuorum is InheritedQuorumBase {
    function aggregate(address key) external view returns (uint256 sum) {
        uint256 lo = type(uint256).max;
        uint256 hi;
        for (uint256 i; i < witnesses.length; ++i) {
            uint256 x = witnesses[i].sample(key);
            sum += x;
            if (x < lo) lo = x;
            if (x > hi) hi = x;
        }
        _validate(witnesses.length, lo, hi);
        return sum / witnesses.length;
    }
}

contract RenamedUnguardedConsensus {
    INumericMember[] internal z;

    function compute(address k) external view returns (uint256 r) {
        for (uint256 j; j < z.length; ++j) r += z[j].sample(k);
        return r / z.length;
    }
}

contract NonEmptyIsNotQuorum {
    INumericMember[] internal entries;

    function compute(address key) external view returns (uint256 sum) {
        require(entries.length > 0, "nonempty");
        for (uint256 i; i < entries.length; ++i) sum += entries[i].sample(key);
        return sum / entries.length;
    }
}

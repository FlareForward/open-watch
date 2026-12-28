#!/usr/bin/env python3
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


HERE = Path(__file__).resolve().parent
CHECK = HERE / "check.py"


ENUM_PRE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;
library EnumerableSetLib {
    uint256 internal constant NOT_FOUND = type(uint256).max;
    uint256 private constant _ZERO_SENTINEL = 0xfbb67fda52d4bfb8bf;
    struct AddressSet { uint256 _spacer; }
    function indexOf(AddressSet storage set, address value) internal view returns (uint256 result) {
        result = NOT_FOUND;
        if (uint160(value) == _ZERO_SENTINEL) return result;
        bytes32 rootSlot = _rootSlot(set);
        /// @solidity memory-safe-assembly
        assembly {
            if iszero(value) { value := _ZERO_SENTINEL }
            result := not(0)
            let rootPacked := sload(rootSlot)
            for {} 1 {} {
                if iszero(shr(160, shl(160, rootPacked))) {
                    if eq(shr(96, rootPacked), value) {
                        result := 0
                        break
                    }
                    break
                }
                mstore(0x20, rootSlot)
                mstore(0x00, value)
                result := sub(sload(keccak256(0x00, 0x40)), 1)
                break
            }
        }
    }
    function _rootSlot(AddressSet storage s) private pure returns (bytes32 r) { assembly { r := s.slot } }
}
"""

ENUM_POST = ENUM_PRE.replace(
    "        assembly {\n            if iszero(value) { value := _ZERO_SENTINEL }",
    "        assembly {\n            value := shr(96, shl(96, value))\n            if iszero(value) { value := _ZERO_SENTINEL }",
)

ENUM_CALL = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;
import {EnumerableSetLib} from "../lib/solady/src/utils/EnumerableSetLib.sol";
contract UseEnum {
    using EnumerableSetLib for EnumerableSetLib.AddressSet;
    EnumerableSetLib.AddressSet private addressSet;
    function f() external view returns (uint256) {
        address dirtyZero = _dirtyAddress(address(0), 1);
        return addressSet.indexOf(dirtyZero);
    }
    function _dirtyAddress(address a, uint256 dirt) internal pure returns (address result) {
        assembly { result := or(a, shl(160, dirt)) }
    }
}
"""

TSTACK_PRE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;
library LibTransient {
    error StackIsEmpty();
    struct TStack { uint256 _spacer; }
    function tStack(uint256 tSlot) internal pure returns (TStack storage ptr) { assembly { ptr.slot := tSlot } }
    function place(TStack storage ptr) internal returns (bytes32 topPtr) {
        assembly {
            topPtr := add(0x100000000, tload(ptr.slot))
            tstore(ptr.slot, topPtr)
        }
    }
    function clear(TStack storage ptr) internal { assembly { tstore(ptr.slot, shl(128, add(1, shr(128, tload(ptr.slot))))) } }
    function top(TStack storage ptr) internal view returns (bytes32 topPtr) {
        /// @solidity memory-safe-assembly
        assembly {
            topPtr := tload(ptr.slot)
            if iszero(topPtr) {
                mstore(0x00, 0xbb704e21) // `StackIsEmpty()`.
                revert(0x1c, 0x04)
            }
        }
    }
    function pop(TStack storage ptr) internal returns (bytes32 lastTopPtr) {
        /// @solidity memory-safe-assembly
        assembly {
            lastTopPtr := tload(ptr.slot)
            if iszero(lastTopPtr) {
                mstore(0x00, 0xbb704e21) // `StackIsEmpty()`.
                revert(0x1c, 0x04)
            }
            tstore(ptr.slot, sub(lastTopPtr, 0x100000000))
        }
    }
}
"""

TSTACK_POST = TSTACK_PRE.replace("if iszero(topPtr)", "if iszero(shl(128, topPtr))").replace(
    "if iszero(lastTopPtr)", "if iszero(shl(128, lastTopPtr))"
)

TSTACK_CALL = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;
import {LibTransient} from "../lib/solady/src/utils/LibTransient.sol";
contract UseStack {
    using LibTransient for LibTransient.TStack;
    function f(uint256 stackSlot) external returns (bytes32) {
        LibTransient.TStack storage stack = LibTransient.tStack(stackSlot);
        stack.place();
        stack.clear();
        return stack.top();
    }
}
"""

LIBBYTES_PRE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;
library LibBytes {
    struct BytesStorage { uint256 _spacer; }
    function setCalldata(BytesStorage storage $, bytes calldata value) internal {}
    function uint8At(BytesStorage storage $, uint256 i) internal view returns (uint8 result) {
        /// @solidity memory-safe-assembly
        assembly {
            for { let packed := sload($.slot) } 1 {} {
                if iszero(eq(or(packed, 0xff), packed)) {
                    if iszero(gt(i, 0x1e)) {
                        result := byte(i, packed)
                        break
                    }
                    if iszero(gt(i, and(0xff, packed))) {
                        mstore(0x00, $.slot)
                        let j := sub(i, 0x1f)
                        result := byte(and(j, 0x1f), sload(add(keccak256(0x00, 0x20), shr(5, j))))
                    }
                    break
                }
                if iszero(gt(i, shr(8, packed))) {
                    mstore(0x00, $.slot)
                    result := byte(and(i, 0x1f), sload(add(keccak256(0x00, 0x20), shr(5, i))))
                }
                break
            }
        }
    }
}
"""

LIBBYTES_POST = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;
library LibBytes {
    struct BytesStorage { uint256 _spacer; }
    function setCalldata(BytesStorage storage $, bytes calldata value) internal {}
    function uint8At(BytesStorage storage $, uint256 i) internal view returns (uint8 result) {
        /// @solidity memory-safe-assembly
        assembly {
            for { let packed := sload($.slot) } 1 {} {
                if iszero(eq(or(packed, 0xff), packed)) {
                    if iszero(lt(i, and(packed, 0xff))) { break }
                    if iszero(gt(i, 0x1e)) {
                        result := byte(i, packed)
                        break
                    }
                    mstore(0x00, $.slot)
                    let j := sub(i, 0x1f)
                    result := byte(and(j, 0x1f), sload(add(keccak256(0x00, 0x20), shr(5, j))))
                    break
                }
                if iszero(gt(shr(8, packed), i)) { break }
                mstore(0x00, $.slot)
                result := byte(and(i, 0x1f), sload(add(keccak256(0x00, 0x20), shr(5, i))))
                break
            }
        }
    }
}
"""

LIBBYTES_CALL = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;
import {LibBytes} from "../lib/solady/src/utils/LibBytes.sol";
contract BytesStore {
    LibBytes.BytesStorage internal value;
    function set(bytes calldata newValue) external { LibBytes.setCalldata(value, newValue); }
    function f() external view returns (uint8) { return LibBytes.uint8At(value, 31); }
    function trigger() external {
        bytes memory previous = new bytes(32);
        previous[31] = 0xbb;
        this.set(new bytes(31));
    }
}
"""

LIBPRNG_PRE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;
library LibPRNG {
    error InvalidNewLazyShufflerLength();
    error LazyShufflerNotInitialized();
    struct LazyShuffler { uint256 _spacer; }
    function initialize(LazyShuffler storage $, uint256 n) internal {}
    function grow(LazyShuffler storage $, uint256 n) internal {
        /// @solidity memory-safe-assembly
        assembly {
            let state := sload($.slot) // The packed value at `$`.
            // If the new length is smaller than the old length, revert.
            if lt(n, shr(224, state)) {
                mstore(0x00, 0xbed37c6e) // `InvalidNewLazyShufflerLength()`.
                revert(0x1c, 0x04)
            }
            if iszero(state) {
                mstore(0x00, 0x1ead2566) // `LazyShufflerNotInitialized()`.
                revert(0x1c, 0x04)
            }
            sstore($.slot, or(shl(224, n), shr(32, shl(32, state))))
        }
    }
}
"""

LIBPRNG_POST = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;
library LibPRNG {
    error InvalidNewLazyShufflerLength();
    error LazyShufflerNotInitialized();
    struct LazyShuffler { uint256 _spacer; }
    function initialize(LazyShuffler storage $, uint256 n) internal {}
    function grow(LazyShuffler storage $, uint256 n) internal {
        /// @solidity memory-safe-assembly
        assembly {
            let state := sload($.slot) // The packed value at `$`.
            if iszero(state) {
                mstore(0x00, 0x1ead2566) // `LazyShufflerNotInitialized()`.
                revert(0x1c, 0x04)
            }
            let o := shr(224, state) // The old length.
            let limit := or(0xfffe, mul(0xffff0000, gt(o, 0xfffe)))
            if or(lt(n, o), gt(n, limit)) {
                mstore(0x00, 0xbed37c6e) // `InvalidNewLazyShufflerLength()`.
                revert(0x1c, 0x04)
            }
            sstore($.slot, or(shl(224, n), shr(32, shl(32, state))))
        }
    }
}
"""

LIBPRNG_CALL = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;
import {LibPRNG} from "../lib/solady/src/utils/LibPRNG.sol";
contract UsePrng {
    using LibPRNG for LibPRNG.LazyShuffler;
    LibPRNG.LazyShuffler private shuffler;
    function f() external { shuffler.initialize(2); shuffler.grow(65535); }
}
"""

DYN_ARRAY_PRE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;
library DynamicArrayLib {
    /// @dev Type to represent a dynamic array in memory.
    /// You can directly assign to `data`, and the `p` function will
    /// take care of the memory allocation.
    struct DynamicArray {
        uint256[] data;
    }
}
"""

DYN_ARRAY_POST = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;
library DynamicArrayLib {
    /// @dev Type to represent a dynamic array in memory.
    /// You can directly assign to `data`, and the `p` function will
    /// take care of the memory allocation.
    ///
    /// Note: The capacity is a prime-checksummed word before the array. If you assign
    /// an array you did not allocate (e.g. from calldata), that word can
    /// masquerade as a capacity, making `p` skip reallocation and write out of bounds.
    /// Arrays brought in via `wrap` carry the same risk, as `wrap` assigns to `data` too.
    /// If you are not assigning to `data` or using `wrap`, you don't have to worry about it.
    struct DynamicArray {
        uint256[] data;
    }
}
"""

DYN_ARRAY_CALL = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;
import {DynamicArrayLib} from "../lib/solady/src/utils/DynamicArrayLib.sol";
contract UseDynArray {
    function f(uint256[] calldata xs) external pure {
        DynamicArrayLib.DynamicArray memory a;
        a.data = xs;
    }
}
"""

DYN_BUFFER_PRE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;
library DynamicBufferLib {
    /// @dev Type to represent a dynamic buffer in memory.
    /// You can directly assign to `data`, and the `p` function will
    /// take care of the memory allocation.
    struct DynamicBuffer {
        bytes data;
    }
}
"""

DYN_BUFFER_POST = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;
library DynamicBufferLib {
    /// @dev Type to represent a dynamic buffer in memory.
    /// You can directly assign to `data`, and the `p` function will
    /// take care of the memory allocation.
    ///
    /// Note: The capacity is a prime-checksummed word before the buffer. If you assign
    /// a bytes you did not allocate (e.g. from calldata), that word can
    /// masquerade as a capacity, making `p` skip reallocation and write out of bounds.
    /// If you are not directly assigning to `data`, you don't have to worry about it.
    struct DynamicBuffer {
        bytes data;
    }
}
"""

DYN_BUFFER_CALL = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;
import {DynamicBufferLib} from "../lib/solady/src/utils/DynamicBufferLib.sol";
contract UseDynBuffer {
    function f(bytes calldata xs) external pure {
        DynamicBufferLib.DynamicBuffer memory b;
        b.data = xs;
    }
}
"""

OZ_PRE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
library Comparators { function lt(uint256 a, uint256 b) internal pure returns (bool) { return a < b; } }
library Arrays {
    function sort(uint256[] memory array, function(uint256, uint256) pure returns (bool) comp) internal pure returns (uint256[] memory) { return array; }
    function sort(address[] memory array) internal pure returns (address[] memory) {
        sort(_castToUint256Array(array), Comparators.lt);
        return array;
    }
    function _castToUint256Array(address[] memory input) private pure returns (uint256[] memory output) {
        assembly {
            output := input
        }
    }
}
"""

OZ_POST = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
library Arrays {
    function sort(uint256[] memory array, function(uint256, uint256) pure returns (bool) comp) internal pure returns (uint256[] memory) { return array; }
    function sort(address[] memory array) internal pure returns (address[] memory) {
        sort(_castToUint256Array(array), _addressLt);
        return array;
    }
    /// @dev Helper: strict comparison of two address values held in (potentially dirty) uint256 words
    function _addressLt(uint256 a, uint256 b) private pure returns (bool) {
        return uint160(a) < uint160(b);
    }
    function _castToUint256Array(address[] memory input) private pure returns (uint256[] memory output) {
        assembly {
            output := input
        }
    }
}
"""

OZ_CALL = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import {Arrays} from "../lib/openzeppelin-contracts/contracts/utils/Arrays.sol";
contract UseArrays {
    function f(address[] memory values, uint256 seed) public pure returns (address[] memory) {
        _dirty(values, seed);
        Arrays.sort(values);
        return values;
    }
    function _dirty(address[] memory values, uint256 seed) internal pure {
        for (uint256 i = 0; i < values.length; ++i) {
            uint256 mask = uint256(keccak256(abi.encode(seed, i))) << 160;
            assembly ("memory-safe") {
                let ptr := add(add(values, 0x20), mul(i, 0x20))
                mstore(ptr, or(mload(ptr), mask))
            }
        }
    }
}
"""


FIXTURES = [
    ("enum", "lib/solady/src/utils/EnumerableSetLib.sol", ENUM_PRE, ENUM_POST, ENUM_CALL, "HIGH"),
    ("tstack", "lib/solady/src/utils/LibTransient.sol", TSTACK_PRE, TSTACK_POST, TSTACK_CALL, "HIGH"),
    ("libbytes", "lib/solady/src/utils/LibBytes.sol", LIBBYTES_PRE, LIBBYTES_POST, LIBBYTES_CALL, "HIGH"),
    ("libprng", "lib/solady/src/utils/LibPRNG.sol", LIBPRNG_PRE, LIBPRNG_POST, LIBPRNG_CALL, "HIGH"),
    ("dynarray", "lib/solady/src/utils/DynamicArrayLib.sol", DYN_ARRAY_PRE, DYN_ARRAY_POST, DYN_ARRAY_CALL, "INFO"),
    ("dynbuffer", "lib/solady/src/utils/DynamicBufferLib.sol", DYN_BUFFER_PRE, DYN_BUFFER_POST, DYN_BUFFER_CALL, "INFO"),
    ("oz", "lib/openzeppelin-contracts/contracts/utils/Arrays.sol", OZ_PRE, OZ_POST, OZ_CALL, "HIGH"),
]


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, root, relpath, text):
        path = root / relpath
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def make_repo(self, lib_rel=None, lib_text=None, call_text=None, init_git=False):
        repo = self.base / f"repo{len(list(self.base.iterdir()))}"
        repo.mkdir()
        if lib_rel:
            self.write(repo, lib_rel, lib_text)
        if call_text:
            self.write(repo, "src/Use.sol", call_text)
        if init_git:
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(
                ["git", "-c", "user.name=test", "-c", "user.email=test@example.com", "commit", "-qm", "fixture"],
                cwd=repo,
                check=True,
            )
        return repo

    def run_audit(self, repo, *args, check_path=CHECK):
        return subprocess.run(
            [sys.executable, str(check_path), str(repo), "--json", *args],
            cwd="/",
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def parse_report(self, proc):
        self.assertEqual(proc.stderr, "")
        report = json.loads(proc.stdout)
        self.assertEqual(report["status"], report["summary"]["status"])
        return report["summary"], report

    def test_json_is_default_and_human_output_is_explicit(self):
        repo = self.make_repo("lib/solady/src/utils/LibPRNG.sol", LIBPRNG_PRE, LIBPRNG_CALL)
        default = subprocess.run(
            [sys.executable, str(CHECK), str(repo)],
            cwd="/",
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        human = subprocess.run(
            [sys.executable, str(CHECK), str(repo), "--human"],
            cwd="/",
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        self.assertEqual(json.loads(default.stdout)["status"], "FINDINGS_PRESENT")
        self.assertIn("SUMMARY status=FINDINGS_PRESENT", human.stdout)

    def test_prefixed_call_postfixed_call_and_no_call_for_each_rule(self):
        for name, lib_rel, pre, post, call, expected_sev in FIXTURES:
            with self.subTest(rule=name, mode="pre-call"):
                repo = self.make_repo(lib_rel, pre, call)
                proc = self.run_audit(repo)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                summary, report = self.parse_report(proc)
                self.assertEqual(summary["status"], "FINDINGS_PRESENT")
                severities = {finding["severity"] for finding in report["findings"]}
                self.assertIn(expected_sev, severities)

            with self.subTest(rule=name, mode="post-call"):
                repo = self.make_repo(lib_rel, post, call)
                proc = self.run_audit(repo)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                summary, report = self.parse_report(proc)
                self.assertEqual(summary["status"], "NO_FINDINGS")
                self.assertEqual(report["findings"], [])

            with self.subTest(rule=name, mode="pre-no-call"):
                repo = self.make_repo(lib_rel, pre, None)
                proc = self.run_audit(repo)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                summary, report = self.parse_report(proc)
                self.assertEqual(summary["status"], "FINDINGS_PRESENT")
                self.assertTrue(report["findings"])
                self.assertTrue(all(f["severity"] == "INFO" for f in report["findings"]))

    def test_no_affected_library_and_empty_repo_enforce(self):
        repo = self.make_repo()
        self.write(repo, "src/Only.sol", "pragma solidity ^0.8.20; contract Only {}\n")
        proc = self.run_audit(repo)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        summary, _ = self.parse_report(proc)
        self.assertEqual(summary["status"], "NO_AFFECTED_LIBRARY_FOUND")

        empty = self.make_repo()
        proc = self.run_audit(empty, "--enforce")
        self.assertEqual(proc.returncode, 1)
        summary, _ = self.parse_report(proc)
        self.assertEqual(summary["status"], "NO_SOLIDITY_FILES_SCANNED")

    def test_scanned_repo_head_is_unchanged(self):
        repo = self.make_repo("lib/solady/src/utils/LibPRNG.sol", LIBPRNG_PRE, LIBPRNG_CALL, init_git=True)
        before = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
        proc = self.run_audit(repo)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.parse_report(proc)
        after = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
        self.assertEqual(before, after)

    def test_enforce_exits_one_on_high_and_error_but_not_info(self):
        high_repo = self.make_repo("lib/solady/src/utils/LibPRNG.sol", LIBPRNG_PRE, LIBPRNG_CALL)
        proc = self.run_audit(high_repo, "--enforce")
        self.assertEqual(proc.returncode, 1)
        summary, _ = self.parse_report(proc)
        self.assertEqual(summary["high"], 1)

        info_repo = self.make_repo("lib/solady/src/utils/LibPRNG.sol", LIBPRNG_PRE, None)
        proc = self.run_audit(info_repo, "--enforce")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        summary, _ = self.parse_report(proc)
        self.assertEqual(summary["info"], 1)

    def test_library_version_undetermined_is_error(self):
        unknown = """pragma solidity ^0.8.4; library LibBytes { struct BytesStorage { uint256 x; } function uint8At(BytesStorage storage $, uint256 i) internal view returns (uint8) { return 0; } }\n"""
        repo = self.make_repo("lib/solady/src/utils/LibBytes.sol", unknown, LIBBYTES_CALL)
        proc = self.run_audit(repo, "--enforce")
        self.assertEqual(proc.returncode, 1)
        summary, report = self.parse_report(proc)
        self.assertEqual(summary["status"], "LIBRARY_VERSION_UNDETERMINED")
        self.assertEqual(report["findings"][0]["severity"], "ERROR")

    def test_mutation_defeats_fixed_body_fingerprint_and_flags_post_fixture(self):
        repo = self.make_repo("lib/openzeppelin-contracts/contracts/utils/Arrays.sol", OZ_POST, OZ_CALL)
        mutated = self.base / "mutated_audit.py"
        source = CHECK.read_text(encoding="utf-8")
        source = source.replace('return "fixed",', 'return "pre-fix",')
        mutated.write_text(source, encoding="utf-8")
        proc = self.run_audit(repo, check_path=mutated)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        summary, report = self.parse_report(proc)
        self.assertEqual(summary["status"], "FINDINGS_PRESENT")
        self.assertTrue(report["findings"])
        self.assertIn(report["findings"][0]["severity"], {"HIGH", "MEDIUM", "INFO"})


if __name__ == "__main__":
    unittest.main()

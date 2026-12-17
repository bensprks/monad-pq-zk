// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {EF5, KoalaBear5} from "../src/fields/KoalaBear5.sol";
import {PublicInputs} from "../src/stark/PublicInputs.sol";
import {KeccakSponge} from "../src/crypto/KeccakSponge.sol";

/// @dev An ordinary revert ends a Halmos path without violating an assertion.
///      Keep input assumptions in the caller and check every production call's outcome.
/// @custom:halmos --loop 8
contract VerifierWireSymbolicTest is Test {
    uint256 private constant PRIME = 2 ** 31 - 2 ** 24 + 1;

    function scan(bytes32[4] calldata words, uint256 len) external pure {
        uint256 start;
        assembly ("memory-safe") {
            start := words
        }
        KoalaBear5.checkCalldataFieldsLE(start, len);
    }

    function _le(bytes32 word, uint256 i) private pure returns (uint256) {
        return uint256(uint8(word[i])) | uint256(uint8(word[i + 1])) << 8 | uint256(uint8(word[i + 2])) << 16
            | uint256(uint8(word[i + 3])) << 24;
    }

    // Scalar comparison for each complete lane, without branching on the individual values.
    function _bad(bytes32 word, uint256 len) private pure returns (uint256 bad) {
        for (uint256 i = 0; i < 32; i += 4) {
            uint256 value = _le(word, i);
            assembly ("memory-safe") {
                bad := or(bad, and(lt(i, len), iszero(lt(value, PRIME))))
            }
        }
    }

    /// @dev Halmos needs concrete CALLDATALOAD offsets. Branch on the length, keeping
    ///      all data including the bytes after the requested range symbolic.
    /// @custom:halmos --loop 32
    function check_wireScan(bytes32[4] calldata words, uint8 choice) public view {
        uint256 bad;
        for (uint256 i = 0; i < 4; ++i) {
            for (uint256 tail = 0; tail < 32; tail += 4) {
                uint256 len = 32 * i + tail;
                if (choice == len) {
                    _checkScan(words, len, (bad | _bad(words[i], tail)) == 0);
                    return;
                }
            }
            bad |= _bad(words[i], 32);
        }
        _checkScan(words, 128, bad == 0);
    }

    function check_wireMisaligned(bytes32[4] calldata words, uint8 len) public view {
        uint256 n = len & 124;
        _checkScan(words, n + 1, false);
        _checkScan(words, n + 2, false);
        _checkScan(words, n + 3, false);
    }

    function _checkScan(bytes32[4] calldata words, uint256 len, bool expected) private view {
        (bool ok, bytes memory err) = address(this).staticcall(abi.encodeCall(this.scan, (words, len)));
        assert(ok == expected);
        if (!ok) assert(err.length == 4 && bytes4(err) == KoalaBear5.NonCanonicalFieldElement.selector);
    }

    function montgomery(bytes32) external pure returns (uint256, bytes32 stored) {
        EF5 raw = KoalaBear5.readMontLE(4);
        KoalaBear5.writeMemMontLE(0, raw);
        assembly ("memory-safe") {
            stored := mload(0)
        }
        return (EF5.unwrap(raw), stored);
    }

    /// @dev Raw packing preserves every u32, including values outside the field.
    function check_wireMontgomeryPacking(bytes32 word) public view {
        uint256 expected;
        for (uint256 i = 0; i < 5; ++i) {
            expected |= _le(word, i * 4) << (i * 48);
        }
        try this.montgomery(word) returns (uint256 raw, bytes32 stored) {
            assert(raw == expected);
            assert(stored == bytes32(bytes20(word)));
        } catch {
            assert(false);
        }
    }

    function canonical(bytes32) external pure returns (uint256) {
        KoalaBear5.checkCalldataFieldsLE(4, 20);
        return EF5.unwrap(KoalaBear5.readCalldataCanonicalLE(4));
    }

    function check_wireMontgomeryConversion(bytes32 word) public view {
        (bool ok, bytes memory data) = address(this).staticcall(abi.encodeCall(this.canonical, (word)));
        assert(ok == (_bad(word, 20) == 0));
        if (!ok) {
            assert(data.length == 4 && bytes4(data) == KoalaBear5.NonCanonicalFieldElement.selector);
            return;
        }

        // Check the inverse against the wire radix before using it in the scalar reference.
        assert(mulmod(1 << 32, KoalaBear5.R_INV, PRIME) == 1);
        uint256 expected;
        for (uint256 i = 0; i < 5; ++i) {
            expected |= mulmod(_le(word, i * 4), KoalaBear5.R_INV, PRIME) << (i * 48);
        }
        assert(abi.decode(data, (uint256)) == expected);
    }

    function sample(bytes32 digestWord) external pure returns (uint256, uint256) {
        KeccakSponge.State memory s = KeccakSponge.init(digestWord, 32);
        s.outWord = digestWord;
        s.outRem = 32;
        uint256 value = KeccakSponge.sampleBase(s);
        return (value, s.outRem);
    }

    /// @dev Plonky3 pops bytes from the end and reads each four-byte group as LE.
    ///      This covers one squeeze that succeeds within the first digest.
    function check_wireSample(bytes32 digestWord) public view {
        uint256 expected;
        uint256 remaining = 32;
        for (uint256 i = 0; i < 8; ++i) {
            remaining -= 4;
            expected = uint256(uint8(digestWord[remaining + 3])) | uint256(uint8(digestWord[remaining + 2])) << 8
                | uint256(uint8(digestWord[remaining + 1])) << 16 | uint256(uint8(digestWord[remaining]) & 127) << 24;
            if (expected < PRIME) break;
        }
        vm.assume(expected < PRIME);
        try this.sample(digestWord) returns (uint256 value, uint256 left) {
            assert(value == expected && left == remaining);
        } catch {
            assert(false);
        }
    }

    function pow(bytes32, bytes32 seed, uint256 bits) external pure returns (bool) {
        KeccakSponge.State memory s = KeccakSponge.init(seed, 64);
        uint256 ptr = s.bufPtr;
        KeccakSponge.checkPow(s, bits, 4); // first four bytes after the selector
        bytes32 buf;
        assembly ("memory-safe") {
            buf := mload(ptr)
        }
        return buf == seed && s.bufPtr == ptr && s.bufLen == 32 && s.outWord == 0 && s.outRem == 0;
    }

    function check_wireZeroPow(bytes32 word, bytes32 seed) public view {
        (bool ok, bytes memory data) = address(this).staticcall(abi.encodeCall(this.pow, (word, seed, 0)));
        assert(ok == (bytes4(word) == 0));
        if (ok) assert(abi.decode(data, (bool)));
        else assert(data.length == 4 && bytes4(data) == KeccakSponge.InvalidProofOfWork.selector);
    }

    function check_wireNoncanonicalPow(bytes32 word, uint8 bits) public view {
        vm.assume(bits > 0 && bits <= 30);
        vm.assume(_le(word, 0) >= PRIME);
        (bool ok, bytes memory err) = address(this).staticcall(abi.encodeCall(this.pow, (word, bytes32(0), bits)));
        assert(!ok && err.length == 4 && bytes4(err) == KoalaBear5.NonCanonicalFieldElement.selector);
    }

    function digest(bytes32 word) external pure returns (uint256 decoded) {
        uint32[] memory inputs = new uint32[](8);
        PublicInputs.writeDigest(inputs, 0, word);
        for (uint256 i = 0; i < 8; ++i) {
            decoded = (decoded << 32) | inputs[i];
        }
    }

    function check_wireDigest(bytes32 word) public view {
        uint256 bad;
        for (uint256 i = 0; i < 8; ++i) {
            uint256 lane = (uint256(word) >> (32 * i)) & 0xffffffff;
            assembly ("memory-safe") {
                bad := or(bad, iszero(lt(lane, PRIME)))
            }
        }
        (bool ok, bytes memory data) = address(this).staticcall(abi.encodeCall(this.digest, (word)));
        assert(ok == (bad == 0));
        if (ok) assert(abi.decode(data, (uint256)) == uint256(word));
        else assert(data.length == 4 && bytes4(data) == PublicInputs.NonCanonicalDigest.selector);
    }

    function encodeAddress(address account, uint32 before, uint32 afterValue)
        external
        pure
        returns (uint32[] memory inputs)
    {
        inputs = new uint32[](8);
        inputs[0] = before;
        inputs[7] = afterValue;
        PublicInputs.writeAddress(inputs, 1, account);
    }

    function check_wireAddress(address account, uint32 before, uint32 afterValue) public view {
        try this.encodeAddress(account, before, afterValue) returns (uint32[] memory inputs) {
            assert(inputs[0] == before && inputs[7] == afterValue);
            uint256 decoded;
            for (uint256 i = 6; i != 0; --i) {
                assert(inputs[i] < (i == 6 ? 1 << 25 : 1 << 27));
                decoded = (decoded << 27) | inputs[i];
            }
            assert(decoded == uint160(account));
        } catch {
            assert(false);
        }
    }
}

// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {LibBytes} from "solady/utils/LibBytes.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {KeccakSponge} from "../../src/crypto/KeccakSponge.sol";
import {PrunedMerkle} from "../../src/crypto/PrunedMerkle.sol";
import {EF5, KoalaBear5} from "../../src/fields/KoalaBear5.sol";
import {IStarkVerifier} from "../../src/interfaces/IStarkVerifier.sol";
import {UniStarkVerifier} from "../../src/stark/UniStarkVerifier.sol";
import {PublicInputs} from "../../src/stark/PublicInputs.sol";
import {Rescue24PublicInputs} from "../../examples/rescue24-withdraw/src/Rescue24PublicInputs.sol";
import {Rescue24WithdrawVerifier} from "../../examples/rescue24-withdraw/src/Rescue24WithdrawVerifier.sol";
import {Rescue24Withdraw100Verifier} from "../../examples/rescue24-withdraw/src/Rescue24Withdraw100Verifier.sol";
import {Rescue24Withdraw128Verifier} from "../../examples/rescue24-withdraw/src/Rescue24Withdraw128Verifier.sol";
import {Rescue24TestStarkVerifier} from "../stark/generated/Rescue24TestStarkVerifier.sol";

/// @dev Minimal concrete subclass to exercise `Rescue24WithdrawVerifier`'s constructor invariants and helper.
contract Rescue24ConfigProbe is Rescue24WithdrawVerifier {
    constructor(StarkParams memory sp, FriParams memory fp) Rescue24WithdrawVerifier(sp, fp) {}

    function encodeRecipientExt(address recipient) external pure returns (uint32[6] memory) {
        return encodeRecipient(recipient);
    }

    function _starkSeed() internal pure override returns (bytes memory) {
        return new bytes(64);
    }
}

/// @dev Only for the known canonical fixture. Hold the exporter's challenges
///      fixed to isolate the constraint identity from Fiat-Shamir and the PCS.
contract Rescue24ConstraintProbe is Rescue24TestStarkVerifier {
    function checkAt(bytes calldata proof, uint256[] memory inputs, EF5 alpha, EF5 zeta) external view {
        uint256 base;
        assembly ("memory-safe") {
            base := proof.offset
        }
        _checkConstraints(base, inputs, alpha, zeta, new EF5[](0));
    }
}

/// @title Rescue24WithdrawVerifierTest
/// @notice Differential and structured mutation tests for `Rescue24WithdrawVerifier` (Athena
///         `RESCUE(p, 24, 8)` true capacity-8 sponge withdrawal circuit with recipient binding).
contract Rescue24WithdrawVerifierTest is Test {
    using stdJson for string;
    using LibBytes for bytes;

    string private constant FIXTURE = "test/fixtures/stark/rescue24/";
    uint256 private constant P = KoalaBear5.P;

    address private constant TEST_RECIPIENT_0 = 0x1111111111111111111111111111111111111101;
    address private constant TEST_RECIPIENT_1 = 0x2222222222222222222222222222222222222202;

    Rescue24TestStarkVerifier private verifier;
    Rescue24Withdraw100Verifier private verifier100;
    Rescue24Withdraw128Verifier private verifier128;

    function setUp() public {
        verifier = new Rescue24TestStarkVerifier();
        verifier100 = new Rescue24Withdraw100Verifier();
        verifier128 = new Rescue24Withdraw128Verifier();
    }

    function test_AcceptsPlonky3ProofsAndRecipientEncoding() public view {
        (, uint32[] memory pis0, bytes memory proof0) = _load(FIXTURE);
        (, uint32[] memory pis1, bytes memory proof1) = _loadAt(FIXTURE, 1);

        assertEq(pis0.length, 32);
        assertEq(pis1.length, 32);

        // Both proofs spend leaves from the same epoch-0 batch root with distinct nullifiers.
        for (uint256 i = 0; i < 8; ++i) {
            assertEq(pis0[i], pis1[i], "shared epoch-0 root");
        }
        bool diffNullifier = false;
        for (uint256 i = 8; i < 16; ++i) {
            if (pis0[i] != pis1[i]) diffNullifier = true;
        }
        assertTrue(diffNullifier, "distinct nullifiers");

        // Recipient binding: 6 x 27-bit little-endian limbs in publicInputs[26..32].
        uint32[6] memory r0 = _encodeRecipient(TEST_RECIPIENT_0);
        uint32[6] memory r1 = _encodeRecipient(TEST_RECIPIENT_1);
        for (uint256 i = 0; i < 6; ++i) {
            assertEq(pis0[26 + i], r0[i], "recipient 0 limb");
            assertEq(pis1[26 + i], r1[i], "recipient 1 limb");
        }

        verifier.verify(pis0, proof0);
        verifier.verify(pis1, proof1);
    }

    function test_ConsumerEncoderMatchesRustProof() public view {
        (, uint32[] memory expected, bytes memory proof) = _load(FIXTURE);
        bytes32[3] memory digests;
        for (uint256 d = 0; d < 3; ++d) {
            for (uint256 lane = 0; lane < 8; ++lane) {
                digests[d] |= bytes32(uint256(expected[8 * d + lane]) << (224 - 32 * lane));
            }
        }
        uint256 amount = uint256(expected[24]) | (uint256(expected[25]) << 30);
        uint32[] memory actual =
            Rescue24PublicInputs.encode(digests[0], digests[1], digests[2], amount, TEST_RECIPIENT_0);
        assertEq(abi.encode(actual), abi.encode(expected));
        verifier.verify(actual, proof);
    }

    function test_ConsumerEncoderRejectsInvalidStatement() public {
        bytes32 bad = bytes32(P << 224);
        vm.expectRevert(PublicInputs.NonCanonicalDigest.selector);
        this.encodeStatement(bad, 0);
        vm.expectRevert(Rescue24PublicInputs.AmountOutOfRange.selector);
        this.encodeStatement(0, Rescue24PublicInputs.MAX_AMOUNT + 1);
    }

    function encodeStatement(bytes32 root, uint256 amount) external pure returns (uint32[] memory) {
        return Rescue24PublicInputs.encode(root, 0, 0, amount, address(type(uint160).max));
    }

    function test_RejectsFrontRunRecipientSubstitution() public {
        (, uint32[] memory pis, bytes memory proof) = _load(FIXTURE);
        uint32[6] memory attacker = _encodeRecipient(address(0xdeadbeef));
        uint32[] memory bad = _copy(pis);
        for (uint256 i = 0; i < 6; ++i) {
            bad[26 + i] = attacker[i];
        }
        vm.expectRevert(KeccakSponge.InvalidProofOfWork.selector);
        verifier.verify(bad, proof);
    }

    /// @dev Compare with the independent row checks in prover/tests/verifier_boundary.rs.
    function test_FixedChallengesSeparateAIRFromRecipientContext() public {
        Rescue24ConstraintProbe probe = new Rescue24ConstraintProbe();
        (string memory json,, bytes memory proof) = _load(FIXTURE);
        uint256[] memory inputs = json.readUintArray(".proofs[0].public_inputs");
        EF5 alpha = _challenge(json, ".challenges.alpha");
        EF5 zeta = _challenge(json, ".challenges.zeta");
        probe.checkAt(proof, inputs, alpha, zeta);
        for (uint256 i = 0; i < inputs.length; ++i) {
            uint256 original = inputs[i];
            inputs[i] = addmod(original, 1, P);
            if (i < 26) vm.expectRevert(IStarkVerifier.InvalidProof.selector);
            probe.checkAt(proof, inputs, alpha, zeta);
            inputs[i] = original;
        }
    }

    function _challenge(string memory json, string memory path) private pure returns (EF5) {
        uint256[] memory c = json.readUintArray(path);
        return KoalaBear5.pack(c[0], c[1], c[2], c[3], c[4]);
    }

    function test_RejectsEveryPublicInputPlusOneOrPlusPAndWrongLengths() public {
        (, uint32[] memory pis, bytes memory proof) = _load(FIXTURE);
        for (uint256 i = 0; i < pis.length; ++i) {
            uint32[] memory bad = _copy(pis);
            // Both verifiers reject these 32 changes at OOD grinding. With a different
            // fixture, a changed input can pass the 8-bit grind and fail later.
            bad[i] = uint32(addmod(pis[i], 1, P));
            vm.expectRevert(KeccakSponge.InvalidProofOfWork.selector);
            verifier.verify(bad, proof);
            bad[i] = uint32(uint256(pis[i]) + P);
            vm.expectRevert(IStarkVerifier.InvalidProof.selector);
            verifier.verify(bad, proof);
        }

        uint32[] memory shorter = new uint32[](31);
        for (uint256 i = 0; i < 31; ++i) {
            shorter[i] = pis[i];
        }
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        verifier.verify(shorter, proof);

        uint32[] memory longer = new uint32[](33);
        for (uint256 i = 0; i < 32; ++i) {
            longer[i] = pis[i];
        }
        vm.expectRevert(IStarkVerifier.InvalidProof.selector);
        verifier.verify(longer, proof);
    }

    struct Section {
        string name;
        bytes4[3] errors;
    }

    function test_RejectsMutationInEveryProofSection() public view {
        (string memory json, uint32[] memory pis, bytes memory proof) = _load(FIXTURE);
        // The first, middle and last bytes need not fail at the same stage.
        // Some next-row columns do not enter the constraint identity.
        bytes4 pow = KeccakSponge.InvalidProofOfWork.selector;
        bytes4 ood = IStarkVerifier.InvalidProof.selector;
        bytes4 path = PrunedMerkle.InvalidMerkleProof.selector;
        Section[14] memory sections = [
            Section("trace_commitment", [pow, pow, pow]),
            Section("quotient_commitment", [pow, pow, pow]),
            Section("ood_pow", [pow, pow, pow]),
            Section("opened_trace_local", [ood, ood, ood]),
            Section("opened_trace_next", [ood, pow, ood]),
            Section("opened_quotient", [ood, ood, ood]),
            Section("opened_random", [pow, pow, pow]),
            Section("pcs_random_openings", [pow, pow, pow]),
            Section("pcs_batch_pow", [pow, pow, pow]),
            Section("pcs_commit_phase", [pow, pow, pow]),
            Section("pcs_final_poly", [pow, pow, pow]),
            Section("pcs_query_pow", [pow, pow, pow]),
            Section("pcs_input_openings", [path, path, path]),
            Section("pcs_fri_openings", [path, path, path])
        ];
        uint256 cursor;
        for (uint256 i = 0; i < sections.length; ++i) {
            Section memory section = sections[i];
            uint256[2] memory span = _section(json, section.name);
            assertEq(span[0], cursor, section.name);
            assertGt(span[1], span[0], section.name);
            uint256[3] memory offsets = [span[0], (span[0] + span[1]) / 2, span[1] - 1];
            for (uint256 j = 0; j < offsets.length; ++j) {
                bytes memory bad = bytes.concat(proof);
                bad[offsets[j]] ^= 0x01;
                _rejectCall(abi.encodeCall(verifier.verify, (pis, bad)), section.errors[j]);
            }
            cursor = span[1];
        }
        assertEq(cursor, proof.length);
    }

    function test_RejectsCrossProof() public {
        (, uint32[] memory pis0, bytes memory proof0) = _load(FIXTURE);
        (, uint32[] memory pis1, bytes memory proof1) = _loadAt(FIXTURE, 1);

        vm.expectRevert(KeccakSponge.InvalidProofOfWork.selector);
        verifier.verify(pis1, proof0);
        vm.expectRevert(KeccakSponge.InvalidProofOfWork.selector);
        verifier.verify(pis0, proof1);
    }

    function test_Production100BitVerifierPinsConfigAndRejectsTestProof() public {
        assertEq(verifier100.logTraceHeight(), 9);
        assertEq(verifier100.traceWidth(), 73);
        assertEq(verifier100.numPublicValues(), 32);
        assertEq(verifier100.numQueries(), 14);
        assertEq(verifier100.logBlowup(), 11);
        assertEq(verifier100.oodPowBits(), 24);
        assertTrue(verifier100.configHash() != bytes32(0));
        assertTrue(verifier100.configHash() != verifier.configHash());

        (, uint32[] memory pis, bytes memory testProof) = _load(FIXTURE);
        vm.expectRevert(KeccakSponge.InvalidProofOfWork.selector);
        verifier100.verify(pis, testProof);
    }

    function test_Production128BitQromVerifierPinsConfigAndRejectsTestProof() public {
        assertEq(verifier128.logTraceHeight(), 9);
        assertEq(verifier128.traceWidth(), 73);
        assertEq(verifier128.numPublicValues(), 32);
        assertEq(verifier128.logBlowup(), 11);
        assertEq(verifier128.logFinalPolyLen(), 6);
        assertEq(verifier128.numQueries(), 21);
        assertEq(verifier128.oodPowBits(), 0);
        assertEq(verifier128.batchPowBits(), 24);
        assertEq(verifier128.commitPowBits(), 18);
        assertEq(verifier128.queryPowBits(), 21);
        assertTrue(verifier128.configHash() != bytes32(0));
        assertTrue(verifier128.configHash() != verifier.configHash());
        assertTrue(verifier128.configHash() != verifier100.configHash());

        (, uint32[] memory pis, bytes memory testProof) = _load(FIXTURE);
        vm.expectRevert(KeccakSponge.InvalidProofOfWork.selector);
        verifier128.verify(pis, testProof);
    }

    /// @dev Walk the flat test profile independently of the exporter's field offsets.
    ///      x + P represents the same field element. Require the canonicality error,
    ///      even where a downstream transcript or Merkle check would reject it too.
    function test_RejectsEveryNonCanonicalProofField() public {
        (string memory json, uint32[] memory pis, bytes memory proof) = _load(FIXTURE);
        verifier.verify(pis, proof);
        // Two roots, OOD witness, two trace points, merged quotient + randomizer,
        // three hiding openings (five extension elements each), batch witness.
        uint256 cursor = 64 + 4 + (2 * 73 + 9 * 5 + 3 * 5) * 20 + 4;
        uint256 fields = _rejectAliases(pis, proof, 64, cursor);
        for (uint256 i = 0; i < 3; ++i) {
            fields += _rejectAliases(pis, proof, cursor + 32, cursor + 36);
            cursor += 36;
        }
        uint256 end = cursor + 4 * 20 + 4; // final polynomial, query witness
        fields += _rejectAliases(pis, proof, cursor, end);
        cursor = end;
        for (uint256 i = 0; i < 5; ++i) {
            (uint256 countOffset, uint256 next) = _tree(proof, cursor, i);
            fields += _rejectAliases(pis, proof, cursor, countOffset);
            cursor = next;
        }
        assertEq(cursor, proof.length);
        assertEq(fields, json.readUint(".field_layout_count"));
    }

    function _rejectAliases(uint32[] memory pis, bytes memory proof, uint256 start, uint256 end)
        private
        returns (uint256)
    {
        assertGt(end, start);
        assertEq((end - start) % 4, 0);
        for (uint256 off = start; off < end; off += 4) {
            vm.expectRevert(KoalaBear5.NonCanonicalFieldElement.selector);
            verifier.verify(pis, _addPLE(proof, off));
        }
        return (end - start) / 4;
    }

    // Two queries per tree. Input leaves include five hiding columns, FRI leaves
    // omit the folded value. Each leaf carries eight salt elements.
    function _tree(bytes memory proof, uint256 start, uint256 i)
        private
        pure
        returns (uint256 countOffset, uint256 end)
    {
        uint256[5] memory data = [uint256((73 + 5) * 4), (45 + 5) * 4, 7 * 20, 7 * 20, 3 * 20];
        countOffset = start + 2 * (data[i] + 8 * 4);
        uint256 siblings = (uint256(uint8(proof[countOffset])) << 8) | uint8(proof[countOffset + 1]);
        end = countOffset + 2 + siblings * 32;
    }

    /// @dev Shorten only the ABI length word, leaving every genuine proof byte in calldata.
    ///      Acceptance must depend on the declared proof slice, including at variable-size paths.
    function test_ExactProofFraming() public view {
        for (uint256 i = 0; i < 2; ++i) {
            (string memory json, uint32[] memory pis, bytes memory proof) = _loadAt(FIXTURE, i);
            bytes memory callData = abi.encodeCall(IStarkVerifier.verify, (pis, proof));
            (bool accepted,) = address(verifier).staticcall(callData);
            assertTrue(accepted);
            uint256 base = callData.length - ((proof.length + 31) & ~uint256(31));
            uint256 cursor = _section(json, "pcs_input_openings")[0];
            // The fixed sections have the same offsets for both proofs.
            string[6] memory fixedSections =
                ["ood_pow", "opened_random", "pcs_random_openings", "pcs_batch_pow", "pcs_final_poly", "pcs_query_pow"];
            for (uint256 j = 0; j < fixedSections.length; ++j) {
                _wrongLength(callData, base, _section(json, fixedSections[j])[1] - 1);
            }
            uint256 commit = _section(json, "pcs_commit_phase")[0];
            for (uint256 j = 1; j <= 3; ++j) {
                _wrongLength(callData, base, commit + j * 36 - 1);
            }
            for (uint256 j = 0; j < 5; ++j) {
                (uint256 countOffset, uint256 next) = _tree(proof, cursor, j);
                _wrongLength(callData, base, countOffset - 1);
                _wrongLength(callData, base, countOffset + 1);
                _wrongLength(callData, base, next - 1);
                _checkSiblings(pis, proof, countOffset, next);
                cursor = next;
            }
            assertEq(cursor, proof.length);
            // The ABI padding supplies actual trailing zero bytes.
            assertGt(callData.length - base, proof.length);
            _wrongLength(callData, base, proof.length + 1);
            _wrongLength(callData, base, callData.length - base);
            _setLength(callData, base, proof.length);
            (accepted,) = address(verifier).staticcall(callData);
            assertTrue(accepted);
        }
    }

    // Keep the length and sibling count consistent with the edited path so rejection
    // must come from the tree walker. Match the typed Rust mutations on proof 0.
    function _checkSiblings(uint32[] memory pis, bytes memory proof, uint256 countOffset, uint256 end) private view {
        uint8 low = uint8(proof[countOffset + 1]);
        bytes memory shorter = bytes.concat(proof.slice(0, end - 32), proof.slice(end));
        shorter[countOffset + 1] = bytes1(low - 1);
        bytes memory longer = bytes.concat(proof.slice(0, end), proof.slice(end - 32));
        longer[countOffset + 1] = bytes1(low + 1);
        _rejectCall(abi.encodeCall(IStarkVerifier.verify, (pis, shorter)), PrunedMerkle.InvalidMerkleProof.selector);
        _rejectCall(abi.encodeCall(IStarkVerifier.verify, (pis, longer)), PrunedMerkle.InvalidMerkleProof.selector);
    }

    function _setLength(bytes memory callData, uint256 base, uint256 len) private pure {
        assembly ("memory-safe") {
            mstore(add(callData, base), len)
        }
    }

    function _wrongLength(bytes memory callData, uint256 base, uint256 len) private view {
        _setLength(callData, base, len);
        _rejectCall(callData, IStarkVerifier.InvalidProof.selector);
    }

    function _rejectCall(bytes memory callData, bytes4 selector) private view {
        (bool ok, bytes memory err) = address(verifier).staticcall(callData);
        assertFalse(ok);
        assertEq(err, abi.encodeWithSelector(selector));
    }

    function test_RejectsWrongRescue24ConstructorShape() public {
        UniStarkVerifier.StarkParams memory sp = UniStarkVerifier.StarkParams({
            logTraceHeight: 9,
            traceWidth: 73,
            numPublicValues: 32,
            logNumQuotientChunks: 3,
            opensNextRow: true,
            oodPowBits: 8,
            airDigest: 0x0df308841fab6b33c110224e44c80a1221f638bbe8b76f7e67c461f7791f5dae
        });
        UniStarkVerifier.FriParams memory fp;
        fp.logBlowup = 2;
        fp.logFinalPolyLen = 5;
        fp.numQueries = 4;
        fp.logArities = new uint256[](3);
        fp.logArities[0] = 2;
        fp.logArities[1] = 2;
        fp.logArities[2] = 1;
        fp.pcsSeed = hex"00";
        fp.friSeed = hex"00";

        // Valid shape deploys cleanly and `encodeRecipient` matches test helper.
        Rescue24ConfigProbe probe = new Rescue24ConfigProbe(sp, fp);
        uint32[6] memory libLimbs = probe.encodeRecipientExt(TEST_RECIPIENT_0);
        uint32[6] memory expLimbs = _encodeRecipient(TEST_RECIPIENT_0);
        for (uint256 i = 0; i < 6; ++i) {
            assertEq(libLimbs[i], expLimbs[i]);
        }

        // Wrong traceWidth.
        sp.traceWidth = 70;
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new Rescue24ConfigProbe(sp, fp);
        sp.traceWidth = 73;

        // Wrong numPublicValues.
        sp.numPublicValues = 26;
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new Rescue24ConfigProbe(sp, fp);
        sp.numPublicValues = 32;

        // Wrong logNumQuotientChunks.
        sp.logNumQuotientChunks = 2;
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new Rescue24ConfigProbe(sp, fp);
        sp.logNumQuotientChunks = 3;

        // Wrong airDigest.
        sp.airDigest = bytes32(uint256(1));
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new Rescue24ConfigProbe(sp, fp);
        sp.airDigest = 0x0df308841fab6b33c110224e44c80a1221f638bbe8b76f7e67c461f7791f5dae;

        // opensNextRow == false.
        sp.opensNextRow = false;
        vm.expectRevert(UniStarkVerifier.InvalidStarkConfig.selector);
        new Rescue24ConfigProbe(sp, fp);
    }

    // ---------------------------------------------------------------- helpers

    /// @dev Encodes a 160-bit EVM address into 6 x 27-bit little-endian canonical KoalaBear limbs.
    function _encodeRecipient(address recipient) private pure returns (uint32[6] memory limbs) {
        uint256 r = uint256(uint160(recipient));
        uint256 mask = (1 << 27) - 1;
        limbs[0] = uint32(r & mask);
        limbs[1] = uint32((r >> 27) & mask);
        limbs[2] = uint32((r >> 54) & mask);
        limbs[3] = uint32((r >> 81) & mask);
        limbs[4] = uint32((r >> 108) & mask);
        limbs[5] = uint32(r >> 135);
    }

    function _load(string memory dir)
        private
        view
        returns (string memory json, uint32[] memory pis, bytes memory proof)
    {
        return _loadAt(dir, 0);
    }

    /// @dev Proof `i` of a fixture: raw `proofs[i].file` next to the metadata-only `fixture.json`.
    function _loadAt(string memory dir, uint256 i)
        private
        view
        returns (string memory json, uint32[] memory pis, bytes memory proof)
    {
        json = vm.readFile(string.concat(dir, "fixture.json"));
        string memory key = string.concat(".proofs[", vm.toString(i), "]");
        pis = _readPis(json, string.concat(key, ".public_inputs"));
        proof = vm.readFileBinary(string.concat(dir, json.readString(string.concat(key, ".file"))));
    }

    function _readPis(string memory json, string memory key) private pure returns (uint32[] memory pis) {
        uint256[] memory raw = json.readUintArray(key);
        pis = new uint32[](raw.length);
        for (uint256 i = 0; i < raw.length; ++i) {
            pis[i] = uint32(raw[i]);
        }
    }

    function _section(string memory json, string memory name) private pure returns (uint256[2] memory r) {
        uint256[] memory a = json.readUintArray(string.concat(".sections.", name));
        r = [a[0], a[1]];
    }

    function _copy(uint32[] memory a) private pure returns (uint32[] memory b) {
        b = new uint32[](a.length);
        for (uint256 i = 0; i < a.length; ++i) {
            b[i] = a[i];
        }
    }

    function _addPLE(bytes memory a, uint256 off) private pure returns (bytes memory b) {
        b = bytes.concat(a);
        uint256 x = uint256(uint8(b[off])) | (uint256(uint8(b[off + 1])) << 8) | (uint256(uint8(b[off + 2])) << 16)
            | (uint256(uint8(b[off + 3])) << 24);
        x += P;
        assert(x < 1 << 32);
        b[off] = bytes1(uint8(x));
        b[off + 1] = bytes1(uint8(x >> 8));
        b[off + 2] = bytes1(uint8(x >> 16));
        b[off + 3] = bytes1(uint8(x >> 24));
    }
}

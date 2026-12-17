//! The same public fixture and single-coordinate statement changes as the Solidity
//! withdrawal tests. The native verifier receives typed values, never EVM calldata.
use monad_pq_prover::aux_stark::{
    AuxVerificationError, prove, transcript::TranscriptFailure, verify,
};
use monad_pq_prover::examples::rescue24_withdraw::{
    LOG_TRACE_HEIGHT, Rescue24WithdrawAir, fixtures::withdrawal_fixture, withdrawal_trace,
};
use monad_pq_prover::stark_wire::{StarkConfig, encode_stark_proof_bytes};
use monad_pq_prover::{Challenger, F, FriConfig, build_pcs};
use p3_air::check_all_constraints;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_keccak::Keccak256Hash;
use rand::{SeedableRng, rngs::StdRng};
use serde_json::Value;

const FIXTURE: FriConfig = FriConfig {
    log_blowup: 1,
    log_final_poly_len: 2,
    max_log_arity: 3,
    num_queries: 2,
    batch_pow_bits: 8,
    commit_pow_bits: 8,
    query_pow_bits: 8,
};

fn config(seed: u64, ood_bits: usize) -> StarkConfig {
    let (pcs, _) = build_pcs(&mut StdRng::seed_from_u64(seed), &FIXTURE);
    StarkConfig::new(pcs, Challenger::from_hasher(vec![], Keccak256Hash {}))
        .with_ood_proof_of_work_bits(ood_bits)
}

#[test]
fn withdrawal_fixture_verdicts() {
    let air = Rescue24WithdrawAir::new(1, LOG_TRACE_HEIGHT);
    let (trace, values) = withdrawal_trace(&air, &withdrawal_fixture(0)).unwrap();
    let config = config(12, 8);
    let mut proof = prove(&config, &air, trace.clone(), &values).unwrap();
    verify(&config, &air, &proof, &values).unwrap();

    // Pin both sides of the EVM call, including all opening and Merkle proof bytes.
    let fixture: Value = serde_json::from_str(include_str!(
        "../../test/fixtures/stark/rescue24/fixture.json"
    ))
    .unwrap();
    assert_eq!(
        fixture["proofs"][0]["public_inputs"],
        serde_json::json!(values.map(|x| x.as_canonical_u32()))
    );
    assert_eq!(
        encode_stark_proof_bytes(&proof, FIXTURE.num_queries, 3),
        include_bytes!("../../test/fixtures/stark/rescue24/proof_0.bin").as_slice()
    );

    for i in 0..values.len() {
        let mut changed = values;
        changed[i] += F::ONE;
        // For this fixed trace only the six address limbs can change without
        // failing a row constraint. The proof still binds each one.
        let rows = check_all_constraints(&air, &trace, &changed, Some(1));
        assert_eq!(rows.failures.is_empty(), i >= 26, "row check, input {i}");
        assert!(
            matches!(
                verify(&config, &air, &proof, &changed),
                Err(AuxVerificationError::Transcript(
                    TranscriptFailure::OodPowWitness
                ))
            ),
            "transcript, input {i}"
        );
    }

    // Same missing and repeated final sibling as the EVM tests, on both input
    // trees and each of the three FRI trees. These decisions come from Plonky3.
    let original = proof.opening_proof.1.clone();
    for tree in 0..5 {
        for extra in [false, true] {
            let fri = &mut proof.opening_proof.1;
            let path = if tree < 2 {
                &mut fri.input_openings[tree].opening_proof.1.sibling_hashes
            } else {
                &mut fri.commit_phase_openings[tree - 2]
                    .opening_proof
                    .1
                    .sibling_hashes
            };
            if extra {
                path.push(*path.last().unwrap());
            } else {
                path.pop().unwrap();
            }
            assert!(
                matches!(
                    verify(&config, &air, &proof, &values),
                    Err(AuxVerificationError::Pcs(_))
                ),
                "tree {tree}, extra sibling {extra}"
            );
            proof.opening_proof.1 = original.clone();
        }
    }
}

#[test]
fn recipient_context_without_ood_grinding() {
    let air = Rescue24WithdrawAir::new(1, LOG_TRACE_HEIGHT);
    let mut witness = withdrawal_fixture(0);
    let (trace, original) = withdrawal_trace(&air, &witness).unwrap();
    witness.recipient = [0xff; 20];
    let (other_trace, other) = withdrawal_trace(&air, &witness).unwrap();
    assert_eq!(trace.values, other_trace.values);
    assert_eq!(original[..26], other[..26]);
    assert!((26..32).all(|i| original[i] != other[i]));

    // Keep OOD grinding out of the rejection oracle. Both contexts have an
    // accepting proof, and every single changed limb reaches PCS verification.
    for (seed, statement, alternate) in [(23, original, other), (24, other, original)] {
        let config = config(seed, 0);
        let proof = prove(&config, &air, trace.clone(), &statement).unwrap();
        verify(&config, &air, &proof, &statement).unwrap();
        for i in 26..32 {
            let mut changed = statement;
            changed[i] = alternate[i];
            assert!(
                matches!(
                    verify(&config, &air, &proof, &changed),
                    Err(AuxVerificationError::Pcs(_))
                ),
                "recipient limb {i}"
            );
        }
    }
}

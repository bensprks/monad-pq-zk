//! Reference withdrawal statement for a privacy pool, built on the core Rescue-24 hash
//! (`crate::rescue24`) and the generic STARK stack. Applications define their own statements;
//! this one pins the `examples/rescue24-withdraw` profile and its benchmarks.
//!
//! Withdrawal STARK AIR under Athena Consortium's unmodified `RESCUE(p, 24, 8)` true capacity-8
//! sponge (report v1.0.1, `t = 24, r = 16, c = 8, alpha = 3, 8` rounds), `k = 1` round per row.
//!
//! True sponge 2-to-1 compression (zero feed-forward):
//!   `C(a, b, dom) = perm_24(a[0..8] || b[0..8] || [dom, 0, 0, 0, 0, 0, 0, 0])[0..8]`.
//! Domain tags: `DOMAIN_LEAF = 1`, `DOMAIN_NODE = 2`, `DOMAIN_NH = 3`, `DOMAIN_PK = 4`.
//! The statement has 36 permutations:
//!   `NH = C(n, TAU, DOMAIN_NH)`,
//!   `C' = C(P', (v'_lo, v'_hi, l), DOMAIN_LEAF)`,
//!   `P  = C(n, s, DOMAIN_PK)`,
//!   `L  = C(P, (v_lo, v_hi, l), DOMAIN_LEAF)`,
//!   and 32 Merkle path levels from `L` to `root` (`DOMAIN_NODE`).
//! Public values (32 total):
//!   `root[8] || nullifier[8] || changeNote[8] || withdrawValueLo || withdrawValueHi || recipientLimbs[6]`.
//! The 6 recipient limbs encode the 160-bit EVM `address recipient` as 6 x 27-bit little-endian
//! canonical limbs (`< P`) and are absorbed into the Fiat-Shamir transcript before `alpha` is
//! sampled, binding the withdrawal recipient without adding AIR constraints.
//!
//! For `k = 1` (`r = 8` rows per permutation, `36 * 8 = 288` used rows -> `2^9 = 512` rows), trace
//! width is 73 columns with 164 constraints of degree at most 3.

use std::borrow::Cow;

use crate::aux_stark::prove;
use crate::encoding::{ADDRESS_LIMBS, encode_address};
use crate::rescue24::{
    Consts, D, Digest, DomainTag, HINT_BYTES, RESCUE_ROUNDS, T, compress24, consts,
    pack_digest_lanes, sponge_input, states,
};
use crate::{Challenger, F, FriConfig, build_pcs, stark_wire};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_fri::fold_schedule;
use p3_keccak::Keccak256Hash;
use p3_matrix::dense::RowMajorMatrix;
use rand::rngs::StdRng;
use rand::{CryptoRng, RngExt, SeedableRng};

const LIMB: usize = 30;
/// The depth of the state tree committed by the v0.1.0 withdrawal AIR.
pub const DEPTH: usize = 32;
const SLOT_NH: usize = 0;
const SLOT_CP: usize = 1;
const SLOT_P: usize = 2;
const SLOT_L: usize = 3;
const SLOT_PATH0: usize = 4;
const SLOTS_USED: usize = SLOT_PATH0 + DEPTH;
const AMOUNT_BITS: usize = 2 * LIMB;
/// Largest note amount supported by the v0.1.0 withdrawal profile, in asset base units.
pub const MAX_AMOUNT: u64 = (1 << AMOUNT_BITS) - 1;
/// Trace height advertised by `Rescue24Withdraw100Verifier`, before masking.
pub const LOG_TRACE_HEIGHT: usize = 9;
const OOD_POW_BITS: usize = 24;
const PRODUCTION_FRI: FriConfig = FriConfig {
    log_blowup: 11,
    log_final_poly_len: 5,
    max_log_arity: 2,
    num_queries: 14,
    batch_pow_bits: 24,
    commit_pow_bits: 20,
    query_pow_bits: 24,
};
/// Pinned 128-bit classical profile (`Rescue24Withdraw128Verifier`):
/// `b = 11`, `21` queries, `f = 64` (2 arity-4 FRI rounds), `ood_pow = 0` (`deep0 = 133.5`b),
/// `batch_pow = 24`, `commit_pow = 18`, `query_pow = 21`, 248-bit leaf salts (`SALT_ELEMS = 8`).
const OOD_128_POW_BITS: usize = 0;
pub const PRODUCTION_128_FRI: FriConfig = FriConfig {
    log_blowup: 11,
    log_final_poly_len: 6,
    max_log_arity: 2,
    num_queries: 21,
    batch_pow_bits: 24,
    commit_pow_bits: 18,
    query_pow_bits: 21,
};
const TAU: [u32; D] = [1, 0, 0, 0, 0, 0, 0, 0];
const DOMAIN_LEAF: u32 = 1;
const DOMAIN_NODE: u32 = 2;
const DOMAIN_NH: u32 = 3;
const DOMAIN_PK: u32 = 4;
pub const RESCUE24_NUM_RECIPIENT_LIMBS: usize = ADDRESS_LIMBS;
pub const RESCUE24_NUM_PUBLIC: usize = 3 * D + 2 + RESCUE24_NUM_RECIPIENT_LIMBS;
const P_U32: u32 = 0x7f00_0001;

/// The v0.1.0 application hash domains.
#[derive(Clone, Copy)]
#[repr(u32)]
pub enum Domain {
    Leaf = DOMAIN_LEAF,
    Node = DOMAIN_NODE,
    Nullifier = DOMAIN_NH,
    PublicKey = DOMAIN_PK,
}

#[doc(hidden)]
pub mod fixtures;

impl Domain {
    /// The canonical capacity-lane domain tag passed to `crate::rescue24::compress`.
    pub const fn tag(self) -> DomainTag {
        DomainTag::from_const(self as u32)
    }
}

/// Computes a compression under one of this statement's domains.
pub fn compress(left: &Digest, right: &Digest, domain: Domain) -> Digest {
    crate::rescue24::compress(left, right, domain.tag())
}

/// Returns a compression under one of this statement's domains and its exact on-chain hint frame.
pub fn compress_with_hints(
    left: &Digest,
    right: &Digest,
    domain: Domain,
) -> (Digest, [u8; HINT_BYTES]) {
    crate::rescue24::compress_with_hints(left, right, domain.tag())
}

/// Encodes the withdrawal recipient as `crate::encoding::encode_address` does.
pub fn encode_recipient(addr: [u8; 20]) -> [F; RESCUE24_NUM_RECIPIENT_LIMBS] {
    encode_address(addr)
}

pub struct Rescue24WithdrawAir {
    k: usize,
    r: usize,
    log_n: usize,
    periodic: Vec<Vec<F>>,
}

impl Rescue24WithdrawAir {
    pub fn new(k: usize, log_n: usize) -> Self {
        assert!(
            k > 0 && RESCUE_ROUNDS.is_multiple_of(k),
            "rounds-per-row must divide 8"
        );
        let r = RESCUE_ROUNDS / k;
        let n = 1usize << log_n;
        assert!(
            n >= SLOTS_USED * r && n > AMOUNT_BITS,
            "trace too short: need 2^{} rows",
            (SLOTS_USED * r - 1).ilog2() + 1
        );
        let c = consts();
        let mut periodic = Vec::new();
        if r > 1 {
            for i in 0..k {
                for a in 0..T {
                    periodic.push((0..r).map(|j| c.rc[2 * (j * k + i)][a]).collect());
                }
            }
            for i in 0..k {
                for a in 0..T {
                    periodic.push((0..r).map(|j| c.d[j * k + i][a]).collect());
                }
            }
            periodic.push(
                (0..r)
                    .map(|j| if j == r - 1 { F::ONE } else { F::ZERO })
                    .collect(),
            );
            periodic.push(
                (0..r)
                    .map(|j| if j == 0 { F::ONE } else { F::ZERO })
                    .collect(),
            );
        }
        let s = Self {
            k,
            r,
            log_n,
            periodic: vec![],
        };
        for row in s.one_hot_rows() {
            periodic.push(
                (0..n)
                    .map(|i| if i == row { F::ONE } else { F::ZERO })
                    .collect(),
            );
        }
        Self { periodic, ..s }
    }

    fn one_hot_rows(&self) -> [usize; 6] {
        let end = |s: usize| s * self.r + self.r - 1;
        [
            end(SLOT_NH),
            end(SLOT_CP),
            end(SLOT_P),
            LIMB - 1,
            AMOUNT_BITS - 1,
            end(SLOT_PATH0 + DEPTH - 1),
        ]
    }

    fn x(&self, i: usize, a: usize) -> usize {
        T * i + a
    }
    fn bit(&self) -> usize {
        T * (self.k + 1)
    }
    fn g(&self) -> usize {
        self.bit() + 1
    }
    fn h(&self) -> usize {
        self.g() + D
    }
    fn brw(&self) -> usize {
        self.h() + D
    }
    // Amount columns are three adjacent (bit, accumulator) pairs for input, change, and withdrawal.
    fn amount_cols(&self) -> [(usize, usize); 3] {
        let start = self.brw() + 1;
        [
            (start, start + 1),
            (start + 2, start + 3),
            (start + 4, start + 5),
        ]
    }
    fn carry(&self) -> usize {
        self.brw() + 7
    }
}

impl crate::aux_stark::AuxAir<F, crate::EF> for Rescue24WithdrawAir {}

impl BaseAir<F> for Rescue24WithdrawAir {
    fn width(&self) -> usize {
        self.carry() + 1
    }

    fn num_public_values(&self) -> usize {
        RESCUE24_NUM_PUBLIC
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }

    fn num_periodic_columns(&self) -> usize {
        self.periodic.len()
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.periodic)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for Rescue24WithdrawAir {
    fn eval(&self, builder: &mut AB) {
        let c = consts();
        let (k, r) = (self.k, self.r);
        let main = builder.main();
        let pv: Vec<AB::Expr> = builder.public_values().iter().map(|&v| v.into()).collect();
        let per: Vec<AB::Expr> = builder
            .periodic_values()
            .iter()
            .map(|&v| v.into())
            .collect();
        let local = main.current_slice();
        let next = main.next_slice();
        let col = |i: usize| -> AB::Expr { local[i].into() };
        let ncol = |i: usize| -> AB::Expr { next[i].into() };
        let cst = |v: F| -> AB::Expr { AB::Expr::from(v) };

        let c0 = |i: usize, a: usize| {
            if r > 1 {
                per[i * T + a].clone()
            } else {
                cst(c.rc[2 * i][a])
            }
        };
        let dd = |i: usize, a: usize| {
            if r > 1 {
                per[(k + i) * T + a].clone()
            } else {
                cst(c.d[i][a])
            }
        };
        let base = if r > 1 { 2 * k * T + 2 } else { 0 };
        let last = if r > 1 {
            per[2 * k * T].clone()
        } else {
            AB::Expr::ONE
        };
        let slot_start = if r > 1 {
            per[2 * k * T + 1].clone()
        } else {
            AB::Expr::ONE
        };
        let (e1, e2, e3, r29, r59, root_sel) = (
            per[base].clone(),
            per[base + 1].clone(),
            per[base + 2].clone(),
            per[base + 3].clone(),
            per[base + 4].clone(),
            per[base + 5].clone(),
        );

        // Rounds: M x^3 + c0 = (M^-1 y - d)^3 for all 24 lanes.
        for i in 0..k {
            let x3: Vec<AB::Expr> = (0..T).map(|a| col(self.x(i, a)).cube()).collect();
            for a in 0..T {
                let lhs = (0..T).fold(c0(i, a), |acc, b| acc + x3[b].clone() * cst(c.m[a][b]));
                let z = (0..T).fold(-dd(i, a), |acc, b| {
                    acc + col(self.x(i + 1, b)) * cst(c.mi[a][b])
                });
                builder.assert_zero(lhs - z.cube());
            }
        }

        // True sponge links: digest is simply `o(j) = X_k[j]` (no feed-forward).
        let xk = |j: usize| col(self.x(k, j));
        let nx = |j: usize| ncol(self.x(0, j));
        let nbit = ncol(self.bit());
        let chain = last.clone() - e1.clone() - e2.clone();
        {
            let mut tr = builder.when_transition();
            for j in 0..D {
                let wire = (AB::Expr::ONE - nbit.clone()) * (nx(j) - xk(j))
                    + nbit.clone() * (nx(D + j) - xk(j));
                let inner = if r > 1 {
                    (AB::Expr::ONE - last.clone()) * (nx(j) - xk(j))
                } else {
                    AB::Expr::ZERO
                };
                tr.assert_zero(inner + chain.clone() * wire);
            }
        }
        if r > 1 {
            for j in D..T {
                builder.assert_zero((AB::Expr::ONE - last.clone()) * (nx(j) - xk(j)));
            }
        }
        // Capacity IV at every slot start: lanes 17..23 are 0; lane 16 is DOMAIN_NODE on all
        // path & padding slots (rows following `last - e1 - e2 - e3`), DOMAIN_LEAF after E1 and E3,
        // DOMAIN_PK after E2, and DOMAIN_NH on first_row.
        for j in (2 * D + 1)..T {
            builder.assert_zero(slot_start.clone() * col(self.x(0, j)));
        }
        {
            let mut tr = builder.when_transition();
            let path_prev = last.clone() - e1.clone() - e2.clone() - e3.clone();
            tr.assert_zero(path_prev * (nx(2 * D) - cst(F::from_u32(DOMAIN_NODE))));
        }

        // Booleans and constant registers.
        let amount_cols = self.amount_cols();
        for b in [self.bit(), self.brw()]
            .into_iter()
            .chain(amount_cols.map(|(bit, _)| bit))
            .chain([self.carry()])
        {
            builder.assert_bool(col(b));
        }
        for i in (self.g()..self.g() + 2 * D).chain([self.brw()]) {
            builder.assert_zero(ncol(i) - col(i));
        }

        // First row: nullifier slot hashes (n, TAU, DOMAIN_NH); range-check accumulators start.
        {
            let mut first = builder.when_first_row();
            for j in 0..D {
                first.assert_zero(col(self.x(0, j)) - col(self.g() + j));
            }
            for (j, &t_j) in TAU.iter().enumerate() {
                first.assert_zero(col(self.x(0, D + j)) - cst(F::from_u32(t_j)));
            }
            first.assert_zero(col(self.x(0, 2 * D)) - cst(F::from_u32(DOMAIN_NH)));
            for (bit, acc) in amount_cols {
                first.assert_zero(col(acc) - col(bit));
            }
            first.assert_zero(col(self.carry()));
        }
        {
            let mut tr = builder.when_transition();
            let keep = AB::Expr::ONE - r29.clone();
            for (bit, acc) in amount_cols {
                tr.assert_zero(ncol(acc) - keep.clone() * col(acc).double() - ncol(bit));
            }
            // MSB first: the next row supplies this bit's carry-in. This equality has no field wrap.
            let [value, change, withdraw] = amount_cols.map(|(bit, _)| col(bit));
            tr.assert_zero(
                value - change - withdraw - ncol(self.carry()) + col(self.carry()).double(),
            );
        }

        let g = |j: usize| col(self.g() + j);
        let h = |j: usize| col(self.h() + j);
        let brw = col(self.brw());
        let vp_lo = h(0) - pv[3 * D].clone() + brw.clone() * cst(F::from_u32(1 << LIMB));
        let vp_hi = h(1) - pv[3 * D + 1].clone() - brw.clone();

        // E1: NH is public; next slot (C') hashes (P', (v'_lo, v'_hi, l), DOMAIN_LEAF).
        {
            let mut b1 = builder.when(e1);
            for j in 0..D {
                b1.assert_zero(xk(j) - pv[D + j].clone());
            }
            b1.assert_zero(nx(D) - vp_lo.clone());
            b1.assert_zero(nx(D + 1) - vp_hi.clone());
            for j in 0..6 {
                b1.assert_zero(nx(D + 2 + j) - h(2 + j));
            }
            b1.assert_zero(nx(2 * D) - cst(F::from_u32(DOMAIN_LEAF)));
        }
        // E2: C' is public; next slot (P) hashes (n, s, DOMAIN_PK).
        {
            let mut b2 = builder.when(e2);
            for j in 0..D {
                b2.assert_zero(xk(j) - pv[2 * D + j].clone());
            }
            for j in 0..D {
                b2.assert_zero(nx(j) - g(j));
            }
            b2.assert_zero(nx(2 * D) - cst(F::from_u32(DOMAIN_PK)));
        }
        // E3: next slot (L) hashes (P, (v_lo, v_hi, l), DOMAIN_LEAF), P on the left.
        {
            let mut b3 = builder.when(e3);
            b3.assert_zero(nbit);
            for j in 0..D {
                b3.assert_zero(nx(D + j) - h(j));
            }
            b3.assert_zero(nx(2 * D) - cst(F::from_u32(DOMAIN_LEAF)));
        }
        // Accumulate 30 bits for each limb. The carry between limbs is the change note's borrow.
        for (selector, limb, change, carry_in) in
            [(r29, 1, vp_hi, brw), (r59, 0, vp_lo, AB::Expr::ZERO)]
        {
            let mut end = builder.when(selector);
            let [value_acc, change_acc, withdraw_acc] = amount_cols.map(|(_, acc)| col(acc));
            end.assert_zero(value_acc - h(limb));
            end.assert_zero(change_acc - change);
            end.assert_zero(withdraw_acc - pv[3 * D + limb].clone());
            end.assert_zero(ncol(self.carry()) - carry_in);
        }
        // ROOT: last path slot's digest is the public root.
        {
            let mut b5 = builder.when(root_sel);
            for (j, pv_j) in pv.iter().enumerate().take(D) {
                b5.assert_zero(xk(j) - pv_j.clone());
            }
        }
    }
}

/// Private inputs to the v0.1.0 withdrawal relation. Siblings are ordered from the leaf upwards.
pub struct WithdrawalWitness {
    pub nullifier: Digest,
    pub secret: Digest,
    pub change_precommitment: Digest,
    pub label: [F; 6],
    pub value: u64,
    pub withdraw_amount: u64,
    pub leaf_index: u32,
    pub siblings: [Digest; DEPTH],
    pub recipient: [u8; 20],
}

#[derive(Debug)]
pub enum WithdrawalError {
    AmountOutOfRange,
    WithdrawalExceedsValue,
    ProvingFailed(String),
}

impl core::fmt::Display for WithdrawalError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::AmountOutOfRange => f.write_str("amount exceeds the 60-bit Rescue-24 profile"),
            Self::WithdrawalExceedsValue => f.write_str("withdrawal exceeds the note value"),
            Self::ProvingFailed(error) => write!(f, "withdrawal proving failed: {error}"),
        }
    }
}

impl std::error::Error for WithdrawalError {}

/// Inputs and packed proof accepted by the v0.1.0 `Rescue24Withdraw100Verifier`.
pub struct WithdrawalProof {
    pub public_inputs: [u32; RESCUE24_NUM_PUBLIC],
    pub proof: Vec<u8>,
}

impl WithdrawalProof {
    /// State-tree root in the Solidity `bytes32` digest encoding.
    pub fn root(&self) -> [u8; 32] {
        self.packed_digest(0)
    }

    /// Public nullifier in the Solidity `bytes32` digest encoding.
    pub fn nullifier(&self) -> [u8; 32] {
        self.packed_digest(D)
    }

    /// Change note in the Solidity `bytes32` digest encoding.
    pub fn change_note(&self) -> [u8; 32] {
        self.packed_digest(2 * D)
    }

    fn packed_digest(&self, offset: usize) -> [u8; 32] {
        pack_digest_lanes(self.public_inputs[offset..offset + D].try_into().unwrap())
    }
}

/// Proves an actual note and Merkle path with the pinned 100-bit profile.
/// Source `rng` from fresh secret entropy. The pool must authenticate the computed root.
pub fn prove_withdrawal_100(
    witness: &WithdrawalWitness,
    rng: &mut impl CryptoRng,
) -> Result<WithdrawalProof, WithdrawalError> {
    prove_withdrawal_with_profile(witness, rng, &PRODUCTION_FRI, OOD_POW_BITS)
}

/// Proves an actual note and Merkle path with the pinned 128-bit classical profile
/// (`Rescue24Withdraw128Verifier`, 248-bit leaf salts).
/// Source `rng` from fresh secret entropy. The pool must authenticate the computed root.
pub fn prove_withdrawal_128(
    witness: &WithdrawalWitness,
    rng: &mut impl CryptoRng,
) -> Result<WithdrawalProof, WithdrawalError> {
    prove_withdrawal_with_profile(witness, rng, &PRODUCTION_128_FRI, OOD_128_POW_BITS)
}

fn prove_withdrawal_with_profile(
    witness: &WithdrawalWitness,
    rng: &mut impl CryptoRng,
    fri: &FriConfig,
    ood_pow_bits: usize,
) -> Result<WithdrawalProof, WithdrawalError> {
    let air = Rescue24WithdrawAir::new(1, LOG_TRACE_HEIGHT);
    let (trace, inputs) = withdrawal_trace(&air, witness)?;
    let mut seeds = [0; 32];
    rng.fill(&mut seeds);
    let (pcs, _) = build_pcs(&mut StdRng::from_seed(seeds), fri);
    let config =
        stark_wire::StarkConfig::new(pcs, Challenger::from_hasher(vec![], Keccak256Hash {}))
            .with_ood_proof_of_work_bits(ood_pow_bits);
    let proof = prove(&config, &air, trace, &inputs)
        .map_err(|error| WithdrawalError::ProvingFailed(format!("{error:?}")))?;
    let log_lde = LOG_TRACE_HEIGHT + 1 + fri.log_blowup;
    let rounds = fold_schedule(
        &[log_lde],
        fri.log_blowup + fri.log_final_poly_len,
        fri.max_log_arity,
    )
    .len();
    Ok(WithdrawalProof {
        public_inputs: inputs.map(|lane| lane.as_canonical_u32()),
        proof: stark_wire::encode_stark_proof_bytes(&proof, fri.num_queries, rounds),
    })
}

/// Builds a witness trace and the canonical public-input field values.
pub fn withdrawal_trace(
    air: &Rescue24WithdrawAir,
    witness: &WithdrawalWitness,
) -> Result<(RowMajorMatrix<F>, [F; RESCUE24_NUM_PUBLIC]), WithdrawalError> {
    if witness.value > MAX_AMOUNT || witness.withdraw_amount > MAX_AMOUNT {
        return Err(WithdrawalError::AmountOutOfRange);
    }
    let change = witness
        .value
        .checked_sub(witness.withdraw_amount)
        .ok_or(WithdrawalError::WithdrawalExceedsValue)?;

    let c = consts();
    let (k, r) = (air.k, air.r);
    let n = 1usize << air.log_n;
    let slots = n / r;
    let fu = F::from_u32;
    let split = |value: u64| [(value & ((1 << LIMB) - 1)) as u32, (value >> LIMB) as u32];
    let original = split(witness.value);
    let withdraw = split(witness.withdraw_amount);
    let borrow = u32::from(original[0] < withdraw[0]);
    let message = |limbs: [u32; 2]| {
        let mut result = [F::ZERO; D];
        result[..2].copy_from_slice(&limbs.map(fu));
        result[2..].copy_from_slice(&witness.label);
        result
    };
    let vl = message(original);
    let vpl = message(split(change));
    let tau = TAU.map(fu);

    let mut ins = vec![[F::ZERO; T]; slots];
    let mut bits = vec![0u32; slots];
    ins[SLOT_NH] = sponge_input(&witness.nullifier, &tau, Domain::Nullifier.tag());
    ins[SLOT_CP] = sponge_input(&witness.change_precommitment, &vpl, Domain::Leaf.tag());
    ins[SLOT_P] = sponge_input(&witness.nullifier, &witness.secret, Domain::PublicKey.tag());
    let nh = compress24(c, &witness.nullifier, &tau, Domain::Nullifier.tag());
    let cp = compress24(c, &witness.change_precommitment, &vpl, Domain::Leaf.tag());
    let p = compress24(
        c,
        &witness.nullifier,
        &witness.secret,
        Domain::PublicKey.tag(),
    );
    ins[SLOT_L] = sponge_input(&p, &vl, Domain::Leaf.tag());
    let mut node = compress24(c, &p, &vl, Domain::Leaf.tag());
    let mut root = [F::ZERO; D];
    for slot in SLOT_PATH0..slots {
        let level = slot - SLOT_PATH0;
        let (b, sib) = if level < DEPTH {
            ((witness.leaf_index >> level) & 1, witness.siblings[level])
        } else {
            (0, [F::ZERO; D])
        };
        let (a, bb) = if b == 0 { (node, sib) } else { (sib, node) };
        ins[slot] = sponge_input(&a, &bb, Domain::Node.tag());
        bits[slot] = b;
        node = compress24(c, &a, &bb, Domain::Node.tag());
        if slot == SLOT_PATH0 + DEPTH - 1 {
            root = node;
        }
    }

    let width = air.width();
    let mut values = vec![F::ZERO; width * n];
    let amounts = [witness.value, change, witness.withdraw_amount];
    let mut accumulators = [F::ZERO; 3];
    for slot in 0..slots {
        let st = states(c, ins[slot]);
        for j in 0..r {
            let row_idx = slot * r + j;
            let row = &mut values[row_idx * width..(row_idx + 1) * width];
            for i in 0..=k {
                row[air.x(i, 0)..air.x(i, 0) + T].copy_from_slice(&st[j * k + i]);
            }
            if j == 0 {
                row[air.bit()] = fu(bits[slot]);
            }
            row[air.g()..air.g() + D].copy_from_slice(&witness.nullifier);
            row[air.h()..air.h() + D].copy_from_slice(&vl);
            row[air.brw()] = fu(borrow);
            if row_idx == LIMB {
                accumulators = [F::ZERO; 3];
            }
            for ((bit_col, acc_col), (value, acc)) in air
                .amount_cols()
                .into_iter()
                .zip(amounts.into_iter().zip(&mut accumulators))
            {
                let bit = if row_idx < AMOUNT_BITS {
                    (value >> (AMOUNT_BITS - 1 - row_idx)) & 1
                } else {
                    0
                };
                row[bit_col] = fu(bit as u32);
                *acc = acc.double() + row[bit_col];
                row[acc_col] = *acc;
            }
            if row_idx < AMOUNT_BITS {
                let shift = AMOUNT_BITS - row_idx;
                let mask = (1 << shift) - 1;
                row[air.carry()] =
                    fu((((amounts[1] & mask) + (amounts[2] & mask)) >> shift) as u32);
            }
        }
    }

    let mut inputs = [F::ZERO; RESCUE24_NUM_PUBLIC];
    inputs[0..D].copy_from_slice(&root);
    inputs[D..2 * D].copy_from_slice(&nh);
    inputs[2 * D..3 * D].copy_from_slice(&cp);
    inputs[24..26].copy_from_slice(&withdraw.map(fu));
    inputs[26..].copy_from_slice(&encode_recipient(witness.recipient));
    Ok((RowMajorMatrix::new(values, width), inputs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aux_stark::{AuxVerificationError, prove, verify};
    use crate::{EF, MyPcs};
    use fixtures::rescue24_withdraw_trace;
    use p3_uni_stark::StarkConfig;

    type TestSC = StarkConfig<MyPcs, EF, Challenger>;
    const TEST_QUERIES: usize = 4;

    fn test_config() -> TestSC {
        let mut rng = StdRng::seed_from_u64(7);
        let fri = FriConfig {
            log_blowup: 2,
            log_final_poly_len: 5,
            max_log_arity: 2,
            num_queries: TEST_QUERIES,
            batch_pow_bits: 0,
            commit_pow_bits: 0,
            query_pow_bits: 0,
        };
        let (pcs, _) = build_pcs(&mut rng, &fri);
        TestSC::new(pcs, Challenger::from_hasher(vec![], Keccak256Hash {}))
            .with_ood_proof_of_work_bits(0)
    }

    #[test]
    fn caller_witness_enforces_amount_bounds() {
        let air = Rescue24WithdrawAir::new(1, LOG_TRACE_HEIGHT);
        let mut witness = fixtures::withdrawal_fixture(1);
        witness.value = MAX_AMOUNT;
        witness.withdraw_amount = MAX_AMOUNT;
        let (trace, inputs) = withdrawal_trace(&air, &witness).unwrap();
        p3_air::check_constraints(&air, &trace, &inputs);

        witness.value -= 1;
        assert!(matches!(
            withdrawal_trace(&air, &witness),
            Err(WithdrawalError::WithdrawalExceedsValue)
        ));
        witness.withdraw_amount = MAX_AMOUNT + 1;
        assert!(matches!(
            withdrawal_trace(&air, &witness),
            Err(WithdrawalError::AmountOutOfRange)
        ));
    }

    #[test]
    fn withdraw_air_satisfies_constraints_and_shared_epoch0_root() {
        let air = Rescue24WithdrawAir::new(1, 9);
        assert_eq!(air.width(), 73);
        assert_eq!(air.num_public_values(), 32);
        let (t0, p0) = rescue24_withdraw_trace(&air, 0);
        let (t1, p1) = rescue24_withdraw_trace(&air, 1);
        // Proof 0 and Proof 1 spend leaves 0 and 1 of the exact same epoch-0 batch.
        assert_eq!(
            &p0[0..8],
            &p1[0..8],
            "proof 0 and proof 1 must share epoch-0 root"
        );
        assert_ne!(&p0[8..16], &p1[8..16], "distinct nullifiers");

        let config = test_config();
        for (trace, pis) in [(t0, p0), (t1, p1)] {
            let proof = prove(&config, &air, trace, &pis).expect("prove valid witness");
            verify(&config, &air, &proof, &pis).expect("verify valid witness");

            let rounds = proof.opening_proof.1.commit_phase_commits.len();
            let recorded = stark_wire::encode_stark_proof(&proof, TEST_QUERIES, rounds);
            let consumer_bytes = stark_wire::encode_stark_proof_bytes(&proof, TEST_QUERIES, rounds);
            assert_eq!(
                consumer_bytes, recorded.bytes,
                "consumer and exporter proof bytes"
            );
        }
    }

    #[test]
    fn withdraw_air_rejects_amount_boundary_mutations() {
        use p3_air::check_all_constraints;

        let air = Rescue24WithdrawAir::new(1, 9);
        let (trace, mut pis) = rescue24_withdraw_trace(&air, 1);
        let rejects = |trace: &RowMajorMatrix<F>, pis: &[F]| {
            !check_all_constraints(&air, trace, pis, Some(1))
                .failures
                .is_empty()
        };
        for row in [0, LIMB, AMOUNT_BITS] {
            let mut bad = trace.clone();
            let carry = &mut bad.values[row * air.width() + air.carry()];
            *carry = F::ONE - *carry;
            assert!(rejects(&bad, &pis), "carry on row {row}");
        }
        pis[24] = F::from_u32(1 << LIMB);
        assert!(
            rejects(&trace, &pis),
            "withdrawal limb outside the 30-bit range"
        );
    }

    #[test]
    fn withdraw_air_rejects_security_mutations() {
        use p3_air::check_all_constraints;

        let air = Rescue24WithdrawAir::new(1, 9);
        let w = air.width();
        let (trace, pis) = rescue24_withdraw_trace(&air, 1);
        let rejects = |t: &RowMajorMatrix<F>, p: &[F]| {
            !check_all_constraints(&air, t, p, Some(1))
                .failures
                .is_empty()
        };

        // 1. Value underflow (`w_hi > v_hi`, withdrawing more than note balance).
        let mut underflow_pis = pis.clone();
        underflow_pis[25] = F::from_u32(10);
        assert!(rejects(&trace, &underflow_pis), "underflow w > v must fail");

        // 2. Wrong borrow register `brw`.
        let mut bad_brw = trace.clone();
        for row in 0..(1usize << air.log_n) {
            bad_brw.values[row * w + air.brw()] = F::ONE - bad_brw.values[row * w + air.brw()];
        }
        assert!(rejects(&bad_brw, &pis), "wrong borrow bit must fail");

        // 3. Mutating change-note `label` (attempting to launder note label into change note).
        let mut bad_label = trace.clone();
        bad_label.values[SLOT_CP * 8 * w + air.x(0, D + 2)] += F::ONE;
        assert!(
            rejects(&bad_label, &pis),
            "mutated change-note label must fail"
        );

        // 4. Non-zero capacity lane (lane 17) at slot start.
        let mut bad_cap = trace.clone();
        bad_cap.values[SLOT_PATH0 * 8 * w + air.x(0, 17)] = F::ONE;
        assert!(rejects(&bad_cap, &pis), "non-zero capacity lane must fail");

        // 5. Wrong domain tag (lane 16) on Merkle path slot.
        let mut bad_dom = trace.clone();
        bad_dom.values[SLOT_PATH0 * 8 * w + air.x(0, 16)] = F::from_u32(DOMAIN_LEAF);
        assert!(rejects(&bad_dom, &pis), "wrong domain tag must fail");
    }

    #[test]
    fn withdraw_air_rejects_flipped_direction_bit() {
        let air = Rescue24WithdrawAir::new(1, 9);
        let (mut trace, pis) = rescue24_withdraw_trace(&air, 0);
        // Flip the direction bit of Merkle path level 0 (row = SLOT_PATH0 * 8 = 32).
        let w = air.width();
        let idx = SLOT_PATH0 * 8 * w + air.bit();
        trace.values[idx] = F::ONE - trace.values[idx];
        let config = test_config();
        let proof = prove(&config, &air, trace, &pis).expect("prove");
        assert!(matches!(
            verify(&config, &air, &proof, &pis),
            Err(AuxVerificationError::OodEvaluationMismatch)
        ));
    }
}

# What acceptance establishes

The review covers the no-aux reference withdrawal path in this tree with Plonky3
[0d80373](https://github.com/Plonky3/Plonky3/tree/0d803737b681774186cd283b1fd2d8e493655c82).
The estimates below are conditional; adaptive knowledge extraction and the compiled HVZK simulator remain open.

## Relation and games

Fix the program, field encoding, profile and public statement x. R(x,w)
requires a trace satisfying the transition, periodic and boundary constraints.
Honest trace tests only establish one direction of the correspondence between
the intended relation and the AIR.

* Soundness bounds acceptance for x outside the language.
* Knowledge requires extraction of a witness for the accepted statement. A
  true statement need not imply that its prover knows a witness. Specify the
  adversary's access to previous proofs and its choice of statements. Include
  public values bound only through the transcript, such as the recipient in
  the reference example. Each application must justify how an extracted
  satisfying trace implies its intended authorization property.
* For privacy compare the joint view of repeated honest proofs to a simulator
  given public statements and the allowed oracle access. Distinguish ideal
  coins, implementation PRG security and the information disclosed by x.

[CMS19 §§8.4–8.6](https://eprint.iacr.org/2019/834.pdf) distinguishes soundness
from knowledge. [Fiat–Shamir Security of FRI and Related SNARKs](https://eprint.iacr.org/2023/1071)
is a starting point for a round-by-round argument. Neither supplies an instantiated
extractor for this fork. In particular, an extractor must bind each committed
oracle to a low-degree candidate, recover compatible openings through the batched
DEEP and FRI rounds, recover a satisfying trace from the quotient identity and
handle adaptive targets and context changes. The proofs below do not assume
that passing Solidity mutations gives such an extractor.

## Parameter accounting

The reference example has 73 trace columns. The trace degree bound doubles
to 1024 for hiding. Each trace opening includes five random columns at each
of two points. Eight quotient chunks each have five coordinates. The merged
matrix adds five randomizer coordinates and five retained random columns at one
point. This gives 2 × (73 + 5) + 8 × 5 + 5 + 5 = 206 batched functions. Check the
subtraction of 8 × 5 dropped random columns in prover/src/stark_gen.rs if this
layout changes. Use the proven Johnson list-decoding calculation or unique
decoding, with the list and grinding corrections of the pinned p3-security.
The Johnson result does not follow from unique decoding alone.

| profile | log blowup | queries | batch / commit / query / OOD PoW | uncapped RBR | log₂ individual threshold |
|---|---:|---:|---|---:|---:|
| shipped example | 11 | 21 | 24 / 18 / 21 / 0 | 131.482 | 64.449 |
| alternate browser experiment | 10 | 23 | 22 / 16 / 21 / 0 | 130.885 | 64.150 |

All use two arity-four folds to a length-64 final polynomial. The classical
calculator caps at 128. Its inputs and the applicability of each term to the
merged protocol remain review obligations. Do not count work twice.

For a per-target query budget t and m targets the conditional database-game
expression evaluated by database_game_estimate is

    min(1, m (6 t² 2^(-RBR) + 24 t³ 2^(-256))).

The union bound needs no independence if each per-target estimate holds in the
joint game. For the shipped example with RBR = 131.482 and one target,
the estimates at log₂ t of 32, 48 and 64 are approximately 2.91e-20, 1.25e-10 and 0.537.
At log₂ t = 48, a million such targets give approximately 0.000125.
These are arithmetic illustrations, not attacks, failure exponents or knowledge bounds.
The salt-only threshold
uses t sqrt(N / p^8) with N the total modeled leaf count. It omits the rest of
the view.

Before applying the oracle-game result, account for verifier queries during
proof expansion and conversion loss. Match the exact chain, domain separation
and sampling law to the reduction. In particular compare aux_stark/transcript.rs,
UniStarkVerifier._verify, KeccakSponge and HidingFriCore for public-value order,
Montgomery representation, challenge rejection, multi-squeeze state, PoW
absorption, fold commitments, repeated indices and Merkle leaf/internal-node
domains. A deployment config hash does not automatically enter Fiat–Shamir.
Bind the exact AIR and profile in application public inputs before sampling
the first challenge. Differential tests cover execution agreement only.

## Partial simulator argument

For one ideal trace column, condition on fixed trace values on H. Interpolating
fresh independent values on the other half of the doubled domain gives
P = P₀ + Z_H T with uniform deg T < 512, by bijectivity of interpolation and
invertibility of Z_H there. For q distinct base points outside H and two
degree-five points in different Frobenius orbits, the corresponding linear map
onto q + 10 base coordinates is surjective. The distinct linear and minimal
polynomial factors are coprime and Z_H is a unit modulo each. CRT gives one
solution of degree below q + 10 and all lifts have the same fiber size
p^(512-q-10). A simulator can sample these observations uniformly conditional
on that fixed point set. Duplicates must return the same answer. Frobenius
conjugates must be related. On H the mask vanishes.

Run cargo test --locked --release --test disclosure from prover/. It checks
the rank over the actual extension on concrete point sets with duplicate,
conjugate and in-domain controls. This tests the model, not a full transcript.
For the quotient masks, if c_last is nonzero the assignment
t_last = -Σ c_i t_i / c_last maps independent masks bijectively onto
ker(c). It removes one degree of freedom per coefficient. Treating those
chunks as independent gives an incorrect simulation argument.

Still required are the joint distribution of both batches conditional on the
quotient relation, the randomizer and retained columns after every fold and
the final polynomial, exceptional challenge probabilities, adaptive queries,
salted authentication paths and oracle programming. Then replace ideal coins
by the seeded streams with an explicit computational loss. No statistical
claim follows for reused seeds. Private streaming data is consumed before
opening even on downstream error. Public preprocessing may be reopened.
This guard cannot prevent a caller from recreating a commitment from a seed.

## Verification boundaries

[Halmos](../test/VerifierWire.halmos.t.sol) checks field slices of 0–128 bytes,
raw packing of five 32-bit lanes, conversion from Montgomery form after
range checks, and the digest and address encoders at fixed offsets.
The sampling check covers one draw that succeeds within one digest. PoW checks
cover a zero budget and noncanonical witnesses for budgets of 1–30 bits.
A valid input must return successfully. The harness catches unexpected reverts
so the caller can fail the assertion.

In the reference withdrawal, the first 26 public values enter the row
constraints. The six recipient limbs bind through the transcript alone.
The [Solidity tests](../test/examples/Rescue24WithdrawVerifier.t.sol) hold the
challenges fixed to isolate the row checks. The [Rust tests](../prover/tests/verifier_boundary.rs)
also disable out-of-domain grinding to test recipient binding at the PCS.
Both verifiers reject changes to each public value and missing or repeated
Merkle siblings on the shared fixture. Solidity also checks field encodings
and proof lengths. These are deterministic test profiles.

Run `python3 -I scripts/check_halmos.py` with the pinned CI tools. The runner
checks the [expected signatures](../test/halmos.txt), successful paths, blocked
paths and loop cutoffs. Grouping enumerates 5, 5 and 15 partitions, five limb
positions and one concrete query per path. Arithmetic checks include bounded
partial sums. Repeated products and replicated lanes are special cases.
The reference withdrawal's two 30-bit limbs assume the stated bit and row
relations. These checks do not prove the full AIR, compiler or verifier.

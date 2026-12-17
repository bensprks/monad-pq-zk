# Repository Constraints & Engineering Guide

This repository (`monad-pq-zk`) is a minimal, `forge install`-able, post-quantum STARK verifier reference for Monad. **Current scope:** the `IPcsVerifier` opening verifier (`HidingFriVerifier`), the `IStarkVerifier` uni-STARK base (`UniStarkVerifier`, with generated verifiers for test AIRs `fib`, `mix`, `bool`), the Athena `RESCUE(p, 24, 8)` true capacity-8 sponge library (`Rescue24HintedSwar`), and public-input encodings (`PublicInputs`) are implemented and differentially tested against Plonky3. `examples/rescue24-withdraw` is a reference application statement (`monad-pq-stark --air rescue24`). Application statements, custody, deposit queues, and V1→V2 rollover contracts live in downstream app repositories that `forge install` this repo.

Mechanical guardrails live in code and CI (`scripts/check_repo.py`, `scripts/bench_fixtures.py`, `foundry.toml`, `.github/workflows/ci.yml`). This file records only the hard invariants and judgment rules that cannot be enforced directly by tooling.

## Hard Cryptographic Invariants

1. **Proven soundness only.** All security parameters must come from proven bounds in the Johnson / unique-decoding regime (`p3-security`, `DKT26`, `BCHKS25`, `BCGM26`). Never use conjectured capacity bounds or ethSTARK heuristics.
2. **Standard 32-byte Keccak-256 for proofs; approved Athena Rescue-24 for v1 app state.** Proof commitments and Fiat–Shamir transcripts must use standard 32-byte Keccak-256 only. Application state may use Athena "Encouraged" `RESCUE(p, 24, 8)` true capacity-8 sponge (`Rescue24HintedSwar`) with a permissionless V1→V2 shielded rollover path in downstream apps. Do not introduce truncated Merkle digests (evaluated and rejected in Experiment 12), elliptic curves (BN254/BN256, BLS12-381), pairings, trusted setups, or unapproved algebraic hashes (Poseidon2) in long-lived on-chain state.
3. **Zero-knowledge honesty.** Never advertise an unreviewed ZK construction (such as LeanZK's STARK-side masking) as production-ready statistical ZK. Production privacy claims require a complete formal HVZK simulator proof and external cryptographic review.
4. **Canonical encodings & exact framing.** Every 4-byte field element, Merkle row element, and PoW witness must enforce `< P`. Zero-budget PoW witnesses must be `0`. Calldata proof length must be checked exactly (no trailing bytes).
5. **PCS-modular & monolithic on Monad.** Keep polynomial opening verification (`IPcsVerifier`) decoupled from application constraints (`IStarkVerifier`) so Monad apps can share one verifier core, review PCS and AIR logic independently, and swap PCS backends without changing app interfaces. Keep the verifier monolithic (single contract `< 128 KiB`, zero `SLOAD`s in hot loops, no `DELEGATECALL`).

## Benchmarking & Reporting Discipline

- **Do not silently relax benchmark targets.** The desktop browser target is ≤10 s (Web Workers + WASM SIMD). If an experiment sweeps a relaxed cap (e.g., 15 s), state the relaxation explicitly.
- **Tie mobile claims to real device measurements.** Do not claim mobile browser compatibility without testing on named devices and browsers (mobile Safari and Chrome enforce much tighter per-tab WASM memory limits than desktop wasm32's 4 GiB cap).
- **Separate measured from projected.** Always label extrapolated figures (e.g., projected PoW grinding, projected recursive aggregation per-user gas/bytes) explicitly as projections—never present them unlabeled alongside measured results.
- **Measure real Monad gas.** Use `scripts/monad_bench.py` on `anvil --network monad`, reporting `charged_gas_max` (`gas_limit` billing), multi-proof gas spread across independent proofs, and structured mutation rejection.

## Code & Repo Hygiene

- **No backwards-compatibility baggage before mainnet deployment.** Nothing in this repo is deployed to a public network yet. Never keep deprecated aliases, legacy wire/ABI shims, reserved empty fields, dead dependencies, or "deployed" / "historical" / "new X" migration prose—remove obsolete code and update interfaces cleanly for v1.
- **Keep `main` lightweight for `forge install`.** Heavy experiment sweeps, duplicate crates, and large raw JSON dumps belong in the `research-archive` git tag/branch, not on `main`.
- **Size budgets** (`check_repo.py`, outside `lib/` and `*.lock`): `src/` and `prover/src/` ≤ 512 KiB each, `test/fixtures/` ≤ 1 MiB, each `examples/*` ≤ 256 KiB, any file ≤ 256 KiB, whole repo ≤ 3 MiB. Commit proofs as raw `.bin`, not hex JSON. Raise a budget only in a PR that says why.
- **Core vs application.** `src/` and the prover library hold primitives that a second application would reuse unchanged. Note formats, statements, and pool policy belong in downstream apps; `examples/` holds at most a lean reference that illustrates integration and benchmarks the stack.
- **Make invalid states unrepresentable.** Prefer closed types (`enum`), immutable pinning, and deterministic CI checks over adding more prose rules here.
- **Comments:** Avoid filler comments, but preserve concise cryptographic and Yul invariant comments (field constants, Montgomery conventions, error selectors, hiding bounds).
- **Security review bar:** Never treat `src/` verifier code or ZK/soundness arguments as auto-mergeable. Changes to `src/` require differential tests against Plonky3, structured mutation tests, and careful review.
- **License:** Plain MIT (`SPDX-License-Identifier: MIT`); no liability disclaimer prose in `README.md`.

## Local Verification Commands

Run before pushing:

```bash
forge fmt --check
forge build --deny warnings
forge lint --report-unused-suppressions
python3 -I scripts/check_repo.py --selftest
forge test -vv
python3 -I scripts/check_halmos.py
(cd prover && cargo test --locked)
python3 -I scripts/monad_bench.py --selftest
python3 -I scripts/bench_fixtures.py
```

When running Rust commands in `prover/`, invoke `cargo` with working directory `prover/` so `prover/rust-toolchain.toml` is picked up.

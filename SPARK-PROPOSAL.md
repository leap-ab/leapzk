## 1. Project overview and positioning / 项目概述与定位

HoldProof is a reusable zero-knowledge primitive for CKB that lets anyone prove **"I control a holding of at least X"** to a third party while revealing **only a nullifier** — not their address, not their exact balance, and not which cell backs the claim.

Where **zk-Lock** conditions *spending* a cell on a Groth16 proof, HoldProof conditions the *creation* of an **attestation** cell on a Groth16 proof. Same on-chain rails (`groth16-ckb`), opposite direction: zk-Lock gates a spend; HoldProof proves a private fact to a verifier.

The cryptographic core — circuit, on-chain verifier type script, and a live testnet deployment — is **already shipped and funded by no one** (see §9). The Spark-funded scope is the integration layer that turns the primitive into something developers can actually consume: a Rust indexer that publishes the Merkle snapshot of eligible holders, a TypeScript SDK for browser proof generation, and a reproducible end-to-end reference demo + tutorial. A production web app and the phase-2 hardening (global nullifier registry, snapshot anchoring) are **out of scope** for this grant (§12).

## 2. Team profile / 团队简介

- **Name:** Abraham Anavheoba
- **GitHub:** [ANAVHEOBA](https://github.com/ANAVHEOBA) (org: `leap-ab`)
- **Contact:** wisdomvolt@gmail.com
- **Role:** Solo developer

**Relevant prior work (already shipped for this project, not funded):**

- **HoldProof circuit** — a Circom/Groth16 circuit (5,983 constraints, BN254), with 9 passing soundness tests (including forged-leaf, over-threshold, and tamper cases).
- **HoldProof type script** — a CKB-VM (RISC-V, `no_std`) type script that reuses the `verifier-core` / `wire-decode` / `groth16-schema` crates from `groth16-ckb` (MIT) and adds the HoldProof policy layer. 5 passing end-to-end `ckb-testtool` tests.
- **Live on Pudge testnet** — script cell, verifying-key cell, and a minted attestation, all confirmed on-chain (transaction hashes in §5 / §8). On-chain verification costs ~84.6M cycles.
- **Public repository:** https://github.com/leap-ab/leapzk (MIT).

## 3. Project background and problem statement / 项目背景与问题陈述

CKB now has the cryptographic building blocks for zero-knowledge: an on-chain Groth16/BN254 verifier (`groth16-ckb`), and `zk-Lock`, which uses it to gate spends. What is still missing is a way to prove a **private fact about holdings** to a third party.

On a transparent chain, "prove you hold ≥ N" normally means revealing your address — which leaks your entire balance and history. There is no standard, privacy-preserving way for an app, a DAO, or an airdrop to learn *"this is a real holder past a threshold"* without learning *who*.

Even with a circuit and the verifier in hand, a developer today must hand-assemble the commitment scheme, the Merkle snapshot of eligible holders, the witness encoding, and the transaction construction for every new use case. The attestation primitive — and the developer-facing integration layer around it — does not exist as ecosystem infrastructure.

## 4. Solution approach / 解决方案

A single, narrow primitive: a CKB **type script** that permits the creation of an attestation cell **iff** a valid Groth16 proof satisfies the HoldProof circuit and policy. The circuit proves, in zero knowledge:

1. knowledge of an `identitySecret` whose commitment's leaf is in a published Merkle snapshot;
2. that the committed `value` is **≥ a threshold** (64-bit range-checked);
3. a `nullifier` derived from the secret and an `externalNullifier` (one anonymous ID per holder per context → sybil resistance);
4. a `signalHash` bound to the recipient (so a proof cannot be stolen from the mempool).

Design choices settled during the already-shipped core work:

- **Trust-minimized, no trusted signer.** The Merkle snapshot is built deterministically from *public* CKB state, so a prover cannot forge `value` — a wrong value yields a leaf that is not in the tree and verification fails. This removes the trusted "Commitment Mapper" that comparable Ethereum systems (Sismo) depend on.
- **Verifying-key storage mirrors the secp256k1 system-script pattern** — a 32-byte `vk_hash` in the type script `args`, with the full verifying key in a shared `cell_dep`.
- **Recipient binding.** `signalHash` must equal the attestation cell's lock-script hash; the on-chain script enforces it, so a proof is non-transferable to another recipient.
- **Minimal on-chain policy, compose for the rest.** The script verifies the proof and records the public statement; global uniqueness and snapshot anchoring are composed in phase-2, keeping the audit surface tight.

## 5. Technical architecture / 技术架构

```mermaid
flowchart TD
    A[Public CKB cells] -->|scan| B[Rust indexer]
    B -->|build| C[Merkle snapshot]
    C -->|serve root and paths| D[HTTP API]
    D -->|fetch path| E[TypeScript SDK]
    I[Circom circuit] -->|snarkjs artifacts| E
    E -->|generate| F[Groth16 proof]
    F -->|mint tx via CCC| G[HoldProof type script on CKB]
    K[groth16-ckb verifier-core] -->|verifies| G
    G -->|attestation cell| H[On-chain record: nullifier, threshold, bound recipient]
```

**Attestation cell (output):**

```text
type.code_hash: (holdproof-type script hash)
type.args:      vk_hash (32B)       # matches VK cell_dep by data_hash
lock:           (recipient)
data:           merkleRoot(32) || threshold(32) || externalNullifier(32)
                || signalHash(32) || nullifier(32) = 160 bytes (public record)
```

**Cell deps (referenced by the mint tx):**

- `holdproof-type` script cell (the code)
- `vkey` cell (data = serialized VK; matched by data_hash)

**Witness (mint tx):**

- `witness.output_type`: molecule `Groth16Witness` = proof (128B) || public_inputs (5 × 32B)

**On-chain script logic** (built on the `verifier-core` crate from `groth16-ckb`), run on each output in the script group at **creation**:

1. Read `vk_hash` from `type.args`; locate the `cell_dep` whose `blake2b(data) == vk_hash`.
2. Decode the `Groth16Witness` from `witness.output_type` (proof + public inputs).
3. Call `verifier-core::verify(vk, proof, public_inputs)`.
4. Enforce HoldProof policy: exactly 5 public inputs; the cell `data` equals the public inputs; `signalHash` equals the cell's lock-script hash reduced into the scalar field.
5. Succeed only if all checks pass.

**Off-chain pipeline** (the Spark-funded integration layer):

```text
public CKB cells -> Rust indexer -> Merkle snapshot root/paths (HTTP API)
                                         |
Circom circuit -> snarkjs proof <- TS SDK (fetch path) -> CCC -> CKB mint tx
```

The indexer and the circuit must agree on the hash function: the indexer builds the tree with a **circomlib-compatible Poseidon**, so the roots and paths it serves match the Poseidon the circuit recomputes in-circuit.

**Live testnet artifacts (already deployed):**

- Script cell: `0xf863d91a640cdf20a9f05a7d5b3efb176a7e8600e74fcfdf58c5498b64f7927b`
- VK cell: `0x6e5ff0d584d846c2131256b7e2d5f512157bdadb3e02583e6b2b41c68169aabd`
- Minted attestation: `0xb4002aabebe71c10dc5c2f9592f61445534ddfa3b582f1c404d8225e07e90725`

## 6. Weekly execution plan / 执行计划

| Week | Focus | Concrete output |
|------|-------|-----------------|
| 1 | Rust indexer: scan Pudge cells via `ckb-sdk`/RPC, define the eligible-holder set, build the Merkle tree with a circomlib-compatible Poseidon | Indexer builds a snapshot root from live testnet cells; a parity test asserts the Rust root == the `circomlibjs` root on fixed vectors |
| 2 | HTTP API (`/snapshot/latest`, `/path?commitment=…`) + TypeScript SDK (`generateProof`, input-builders) wrapping snarkjs and the circuit artifacts | SDK fetches a path from the backend and produces a valid proof end-to-end, programmatically |
| 3 | Reference demo (CLI + minimal web page): given an address, fetch the snapshot, prove "≥ threshold", mint + verify an attestation on Pudge | A reproducible end-to-end run from clean checkout → a testnet attestation tx hash |
| 4 | Tutorial, architecture docs, reproducibility CI (pin Circom/snarkjs, verify vkey hash) | A third party can follow the tutorial from clean checkout to a successful testnet attestation |

Four weeks solo. Conservative by design: it excludes scope I cannot defend within Spark's timeline (production web app, wallet integration, phase-2 hardening, mainnet).

## 7. Funding requirements / 所需资金与资金分配明细

Total request: **$1,680**.

| Item | Hours / cost | Subtotal |
|------|--------------|----------|
| Rust indexer + circomlib-Poseidon parity (week 1) | 45h × $12/hr | $540 |
| HTTP API + TypeScript SDK (week 2) | 45h × $12/hr | $540 |
| Reference demo (CLI + minimal web) + end-to-end on Pudge (week 3) | 30h × $12/hr | $360 |
| Tutorial + docs + reproducibility CI (week 4) | 20h × $12/hr | $240 |
| **Total** | **140h** | **$1,680** |

Payment cadence per Spark norms: 20% upfront at project start, 80% drawn at weekly sync meetings based on demonstrated progress.

## 8. Deliverables and verification methods / 交付物与验证方式

| Deliverable | How to verify |
|-------------|---------------|
| Rust indexer + snapshot API | Public GitHub repo; `cargo run` builds a root from live Pudge cells; `cargo test` passes |
| Poseidon parity | CI test asserts the Rust Merkle root equals the `circomlibjs` root on committed vectors |
| TypeScript SDK | npm-installable; `generateProof(...)` returns a proof that `snarkjs.verify` accepts |
| End-to-end reference demo | A documented command produces a Pudge attestation **transaction hash** from a clean checkout |
| Tutorial | Markdown in repo: "Prove you hold ≥ X on CKB, privately"; a third party reproduces it clean-checkout → testnet attestation |
| Already-live testnet artifacts | Explorer links for the script cell, VK cell, and minted attestation (§5) |

Documentation scope: repository markdown only (README, tutorial, architecture reference, SDK docs). No hosted docs site within this grant.

## 9. Current state vs funded scope / 当前状态 vs. 资助范围

**Already shipped (not funded by this grant):**

- HoldProof circuit (Circom/Groth16, 5,983 constraints, 9 soundness tests).
- HoldProof on-chain type script (RISC-V, reuses `groth16-ckb`'s verifier core + HoldProof policy), 5 end-to-end CKB-VM tests.
- Live Pudge deployment: script cell, VK cell, and a **minted attestation** (verified on-chain).

**Funded by this grant:**

- The Rust indexer that builds and publishes the public-cell Merkle snapshot (root + paths).
- The TypeScript SDK for browser proof generation.
- A reproducible end-to-end reference demo + tutorial.

**Explicitly out of scope for this grant (§12):**

- Production web application and wallet integration.
- Phase-2 hardening: SMT global nullifier-uniqueness registry; on-chain `merkleRoot` anchoring cell.
- Mainnet deployment (audit-gated; requires a multi-party trusted-setup ceremony).

## 10. CKB ecosystem alignment / CKB 生态契合度

- **Complements existing zk work.** zk-Lock gates spends; the SP1 verifier (XuJiandong's team) is for heavy computation; HoldProof is the attestation primitive. All three are complementary uses of `groth16-ckb`.
- **Builds on what is already shipped.** It turns `groth16-ckb` into the load-bearing piece of a second ecosystem primitive rather than an orphan demo.
- **Unlocks new application categories.** Sybil-resistant airdrops, token-gated DAO/app access, private proof-of-funds for OTC/lending, and eligibility tiers all reduce to "prove ≥ X privately" once the primitive exists.
- **Idiomatic cell-model / Web5 design.** A single-purpose attestation cell that composes with other scripts, rather than a monolithic stack — small composable primitives layered organically.

## 11. Risks and mitigations / 风险与缓解措施

| Risk | Mitigation |
|------|------------|
| Poseidon mismatch: a Rust Poseidon with different constants than circomlib would make every proof fail | Use a circomlib-compatible Poseidon (`poseidon-rs`); a CI parity test asserts the Rust root equals the `circomlibjs` root on fixed vectors before any other work proceeds |
| Defining the "eligible-holder set" from public cells is convention-dependent | v1 uses a documented registration convention (cells carrying an `identityCommitment`); canonical-snapshot anchoring is deferred to phase-2 and stated as such |
| snarkjs / Circom version drift breaks reproducibility | Pin exact versions; CI verifies the vkey hash is unchanged at each commit |
| Indexer trust: the snapshot is reproducible from public state but not yet anchored on-chain | Documented as trust-minimized (anyone can recompute the root); on-chain anchoring is phase-2 |
| Verifier cycle cost ~84.6M per verification | Empirically measured (~2.4% of a block budget); acceptable for the attestation workloads this milestone targets |

## 12. Out of scope (explicit) / 明确不在范围内

To keep evaluation crisp, this grant does **not** cover: a production web application, wallet integration, the phase-2 SMT nullifier-uniqueness registry, on-chain snapshot anchoring, a multi-party trusted-setup ceremony, mainnet deployment, or a security audit. These are deliberately deferred so the Spark milestone stays focused on the developer-facing integration layer on testnet.

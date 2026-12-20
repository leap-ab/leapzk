# HoldProof — Unlinkable Holder Attestation for CKB

Prove **"I control a holding of at least _X_"** to a third party, revealing **only a nullifier** —
not your address, not your exact balance, not which of your cells backs the claim.

HoldProof is a small, reusable zero-knowledge primitive for Nervos CKB: a Groth16 circuit, an
on-chain verifier **type script**, and the tooling to mint a verifiable attestation. It is
**live on the CKB Pudge testnet** today.

---

## ✅ Live on Pudge testnet

A real circom/snarkjs proof, verified inside CKB-VM by our deployed script, minting a real
attestation cell — all inspectable on the public explorer:

| Artifact | Transaction |
|----------|-------------|
| Verifier script cell (99 KB) | [`0xf863d9…927b`](https://pudge.explorer.nervos.org/transaction/0xf863d91a640cdf20a9f05a7d5b3efb176a7e8600e74fcfdf58c5498b64f7927b) |
| Verifying-key cell | [`0x6e5ff0…aabd`](https://pudge.explorer.nervos.org/transaction/0x6e5ff0d584d846c2131256b7e2d5f512157bdadb3e02583e6b2b41c68169aabd) |
| **Minted attestation** | [`0xb4002a…0725`](https://pudge.explorer.nervos.org/transaction/0xb4002aabebe71c10dc5c2f9592f61445534ddfa3b582f1c404d8225e07e90725) |

The mint transaction confirming is the proof: the type script executed on-chain, verified the
Groth16/BN254 proof (~84.6M cycles), and enforced the HoldProof policy. The network would have
rejected it otherwise.

---

## Why this, and why it's not redundant

CKB already has **zk-Lock** (a Groth16 *lock* that gates how a cell is **spent**) and the
`groth16-ckb` verifier it builds on. HoldProof is deliberately the complement:

> **zk-Lock gates a spend. HoldProof is an _attestation_ — it proves a private fact to a third
> party at cell _creation_. Same Groth16 rails, opposite direction.**

On a fully transparent chain, hiding a balance is meaningless unless you also hide _which_
address is yours. So the real primitive is: *prove that **some** registered holding you control
is ≥ a threshold, without revealing which one* — Semaphore-shaped: a Merkle membership proof +
a threshold comparator + a nullifier.

## How it works

```mermaid
flowchart LR
    A[Browser: secret + value] -->|circom/snarkjs| B[Groth16 proof]
    C[Backend indexer] -->|public CKB cells| D[Merkle snapshot root]
    B --> E[Molecule witness]
    D --> E
    E --> F[CKB type script]
    F -->|groth16-ckb verify + policy| G[Attestation cell on-chain]
    G -. reveals only .-> H[nullifier + threshold + bound recipient]
```

The circuit proves, in zero knowledge:

| Step | Constraint |
|------|-----------|
| 1 | `identityCommitment = Poseidon(identitySecret)` |
| 2 | `leaf = Poseidon(identityCommitment, value)` |
| 3 | `leaf` ∈ `merkleRoot` (Merkle inclusion) |
| 4 | `value ≥ threshold` (64-bit range-checked) |
| 5 | `nullifier = Poseidon(Poseidon(identitySecret,1), externalNullifier)` |
| 6 | `signalHash` bound into the proof (anti front-running) |

**Trust-minimized:** the Merkle tree is built deterministically from _public_ CKB state, so a
prover cannot forge `value` — a wrong value yields a leaf that isn't in the tree. No trusted
Commitment Mapper (unlike Sismo's Hydra scheme). On-chain, `signalHash` must equal the recipient
cell's lock hash, so a stolen proof can't be replayed to a different recipient.

## Repository layout

```
holdproof-circuits/   ZK circuit (Circom/Groth16), prover, 9 soundness tests
holdproof-scripts/    CKB type script (Rust→RISC-V) + ckb-testtool integration tests
  ├── script/         on-chain workspace (no_std, forks groth16-ckb's verifier core)
  ├── host/           snarkjs→arkworks→Molecule encoders
  ├── integration-tests/  end-to-end CKB-VM tests (5/5 passing)
  └── deploy/         CCC tooling: gen-account, preflight, deploy, mint
```

## Build & test

```bash
# Circuit: compile, trusted setup, test, prove-check
cd holdproof-circuits && npm install && npm test

# On-chain script: build the RISC-V binary (needs LLVM clang + riscv target)
cd holdproof-scripts && bash scripts/build.sh

# End-to-end in CKB-VM (real proof minting an attestation)
cargo test --test attestation
```

See each subdirectory's `README.md` / `ATTRIBUTION.md` for details.

## Status

**Done & proven:** circuit (sound, tested), on-chain verifier + policy, verified in CKB-VM,
**deployed + minted live on Pudge**.

**Roadmap (next deliverables):** backend indexer (public-cell Merkle snapshot), TypeScript SDK,
a "prove ≥ X in the browser" demo UI, and phase-2 hardening — `merkleRoot` anchoring via a
snapshot-registry cell and an SMT nullifier-uniqueness registry. A multi-party trusted-setup
ceremony is a mainnet prerequisite (testnet uses a single-contribution key).

## Attribution

Built on the open-source work of the CKB and Ethereum zk communities — **groth16-ckb**
(Cecilia Mulandi), **Sismo**, **Tornado Cash**, **circomlib**, **arkworks**, and **snarkjs**.
Each subproject's `ATTRIBUTION.md` records exactly what was reused vs. authored here.

## License

MIT.

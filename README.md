<div align="center">

# HoldProof

**Prove you hold enough — without revealing who you are, how much you have, or which coins are yours.**

A small, reusable zero-knowledge primitive for Nervos CKB.
Circuit → on-chain verifier → verifiable attestation. **Already live on CKB Pudge testnet.**

`Groth16 / BN254` · `Circom + arkworks` · `CKB-VM type script` · `MIT`

</div>

---

## The problem, in one breath

On a public blockchain, "prove you own at least 1,000 CKB" normally means **showing your
address** — which leaks your entire balance and transaction history. There is no private way
to say *"I'm a real holder past this bar"* to an app, a DAO, or an airdrop.

**HoldProof fixes that.** You prove, in zero knowledge, that **some holding you control is ≥ a
threshold**, and the chain records **only a nullifier** — not your address, not your exact
amount, not which cell backs the claim. One proof, one anonymous "yes, they qualify."

## What you could build on it

| Use case | Without HoldProof | With HoldProof |
|---|---|---|
| **Sybil-resistant airdrop / allowlist** | dox every claimant's address & balance | one anonymous nullifier per holder; claim once, privately |
| **Token-gated DAO / app access** | reveal holdings to the gatekeeper | prove "≥ threshold" without showing the wallet |
| **Private proof-of-funds (OTC / P2P / lending)** | screenshot a balance, trust it | a cryptographic, on-chain-verifiable "≥ X" |
| **Eligibility / reputation tiers** | balances public forever | threshold membership, nothing more |

---

## 🟢 Live on Pudge testnet — verify it yourself

A real Circom/snarkjs proof, verified **inside CKB-VM by our deployed script**, minting a real
attestation cell. Open them in the public explorer:

| Artifact | Transaction |
|----------|-------------|
| Verifier script cell | [`0xf863d9…927b`](https://pudge.explorer.nervos.org/transaction/0xf863d91a640cdf20a9f05a7d5b3efb176a7e8600e74fcfdf58c5498b64f7927b) |
| Verifying-key cell | [`0x6e5ff0…aabd`](https://pudge.explorer.nervos.org/transaction/0x6e5ff0d584d846c2131256b7e2d5f512157bdadb3e02583e6b2b41c68169aabd) |
| **Minted attestation** | [`0xb4002a…0725`](https://pudge.explorer.nervos.org/transaction/0xb4002aabebe71c10dc5c2f9592f61445534ddfa3b582f1c404d8225e07e90725) |

> The mint transaction being **accepted by the network is the proof**: CKB nodes re-ran the type
> script, verified the Groth16/BN254 proof, and enforced every policy check. A bad proof or a
> stolen one would have been rejected at consensus.

Reproduce the whole thing locally in three commands:

```bash
cd holdproof-circuits && npm install && npm test   # 9 circuit soundness tests
cd ../holdproof-scripts && bash scripts/build.sh    # build the RISC-V verifier
cargo test --test attestation                       # 5 end-to-end CKB-VM tests, real proof
```

---

## How is this not just zk-Lock again?

CKB already funds strong zk infrastructure. HoldProof is deliberately the **missing complement**,
not a duplicate:

| | **zk-Lock** | **SP1 (via groth16-ckb)** | **HoldProof** |
|---|---|---|---|
| Role | a Groth16 **lock** | heavy **general computation** proofs | an **attestation** primitive |
| Direction | gates how a cell is **spent** | proves arbitrary programs | proves a private fact at cell **creation** |
| Scope | simple spend conditions | complex off-chain compute | one narrow, reusable claim: "holder ≥ X" |
| Shares rails | `groth16-ckb` | `groth16-ckb` | `groth16-ckb` + zk-Lock's verifier core |

> **zk-Lock gates a spend. HoldProof proves a fact to a third party. Same Groth16 rails,
> opposite direction.**

---

## How it works

```mermaid
flowchart LR
    subgraph Browser["User's browser (secrets never leave)"]
      A[identitySecret + value] --> B[Circom/snarkjs proof]
    end
    subgraph Backend["Rust indexer (trust-minimized)"]
      C[public CKB cells] --> D[Merkle snapshot root]
    end
    B --> E[Molecule witness]
    D --> E
    E --> F[HoldProof type script in CKB-VM]
    F -->|groth16-ckb verify + policy| G[Attestation cell on-chain]
    G -. reveals only .-> H[nullifier · threshold · bound recipient]
```

The circuit proves, in zero knowledge:

| # | Constraint | Purpose |
|---|-----------|---------|
| 1 | `identityCommitment = Poseidon(identitySecret)` | your hidden identity |
| 2 | `leaf = Poseidon(identityCommitment, value)` | commit to your holding |
| 3 | `leaf ∈ merkleRoot` | the holding is in the public snapshot |
| 4 | `value ≥ threshold` (64-bit range-checked) | **the actual claim** |
| 5 | `nullifier = Poseidon(Poseidon(secret,1), externalNullifier)` | one anonymous ID → sybil resistance |
| 6 | `signalHash` bound into the proof | ties it to a recipient (anti front-running) |

**Public inputs:** `merkleRoot, threshold, externalNullifier, signalHash, nullifier`.
**Private:** `identitySecret, value, Merkle path`.

### Why it's trust-minimized (the design that matters)

- **You can't forge your balance.** The Merkle tree is built deterministically from *public* CKB
  state, so a wrong `value` produces a leaf that isn't in the tree and the proof fails — no
  trusted signer required (unlike Sismo's Commitment Mapper).
- **A proof can't be stolen.** On-chain, `signalHash` must equal the recipient cell's lock hash,
  so a proof lifted from the mempool won't verify for anyone else.
- **It runs on real CKB.** The verifier reuses the audited-path `groth16-ckb` core; one
  verification costs **~84.6M cycles (~2.4% of the block limit)**.

---

## By the numbers

| | |
|---|---|
| Circuit constraints | **5,983** (Groth16/BN254) |
| Circuit tests | **9 / 9** passing (incl. forged-leaf, over-threshold, tamper) |
| End-to-end CKB-VM tests | **5 / 5** passing (real proof mints, attacks rejected) |
| On-chain verification cost | **~84.6M cycles** (~2.4% block budget) |
| Verifier binary | ~99 KB RISC-V, no_std |
| VK cell / witness / attestation data | 462 B / 322 B / 160 B |

---

## Repository layout

```
holdproof-circuits/      Circom/Groth16 circuit, prover, trusted setup, tests
holdproof-scripts/       CKB verifier + tooling
  ├── script/            on-chain workspace (Rust→RISC-V, no_std)
  │   └── crates/holdproof-type   the type script: verify + HoldProof policy
  ├── host/              snarkjs → arkworks → Molecule encoders
  ├── integration-tests/ end-to-end CKB-VM tests
  └── deploy/            CCC tooling: gen-account, preflight, deploy, mint
holdproof-backend/       (planned) Rust indexer + API: public-cell Merkle snapshot
holdproof-app/           (planned) production web app: "prove ≥ X" in the browser
```

Each subproject carries its own `README.md` and `ATTRIBUTION.md`.

---

## Project status & roadmap

**Shipped and proven:** the ZK circuit, the on-chain verifier + policy, end-to-end verification
in CKB-VM, and a **live deployment + minted attestation on Pudge**.

**Next deliverables:**

- [ ] **Backend indexer (Rust)** — scan public CKB cells, build & publish the Merkle snapshot
      root via an HTTP API. Uses a **circomlib-compatible Poseidon** so the roots and paths it
      serves match what the circuit recomputes in-circuit.
- [ ] **TypeScript SDK** — `generateProof` / input-builders for browser proof generation (snarkjs).
- [ ] **Production web app** — a polished UI: "prove ≥ X in the browser," verifier confirms,
      balance never shown.
- [ ] **Phase-2 hardening** — `merkleRoot` anchoring via a snapshot-registry cell; an SMT
      nullifier-uniqueness registry for global double-attestation prevention.
- [ ] **Mainnet readiness** — a multi-party trusted-setup ceremony (testnet uses a single
      contribution; this is documented, not glossed over).

## Security & honest limitations

- The testnet verifying key comes from a **single-contribution** trusted setup — fine for a
  PoC, **not** mainnet. A proper MPC ceremony is a tracked prerequisite.
- v1 records the nullifier on-chain (off-chain dedup); **global** uniqueness via an SMT registry
  is phase-2.
- v1 records the `merkleRoot` it proved against; verifying that root is a *canonical* snapshot is
  the consumer's job until the phase-2 anchoring cell lands.
- The `groth16-ckb` verifier core is pre-audit (testnet-only upstream).

## Attribution

Stands on open-source shoulders — **groth16-ckb** (Cecilia Mulandi), **Sismo**, **Tornado Cash**,
**circomlib**, **arkworks**, **snarkjs**. The `ATTRIBUTION.md` in each subproject records exactly
what was reused versus authored here.

## License

[MIT](LICENSE).

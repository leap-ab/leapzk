# @holdproof/circuits

The zero-knowledge core of **HoldProof** — *unlinkable holder attestation* for CKB.

Prove **"I control a holding of at least `threshold`"** to a third party, revealing
only a nullifier. The verifier learns that a distinct holder cleared the bar — not who,
and not the exact amount.

This repo is the root of the project's dependency tree. It publishes two things everything
else consumes:

1. **`verification_key.json`** → embedded in the on-chain CKB verifier script (`holdproof-scripts`, via `groth16-ckb`).
2. **A prover** (`holdproof.wasm` + `holdproof.zkey`) → run in the browser / backend to generate proofs.

## The circuit

`circuits/holdproof.circom` proves, in zero knowledge:

| Step | Constraint |
|------|-----------|
| 1 | `identityCommitment = Poseidon(identitySecret)` |
| 2 | `leaf = Poseidon(identityCommitment, value)` |
| 3 | `leaf` is included in `merkleRoot` (Merkle path) |
| 4 | `value >= threshold` (range-checked to 64 bits — CKB amounts fit with headroom) |
| 5 | `nullifier == Poseidon(Poseidon(identitySecret, 1), externalNullifier)` |
| 6 | `signalHash` bound into the constraint system (context binding) |

Public signals: `merkleRoot`, `threshold`, `externalNullifier`, `signalHash`, `nullifier`.
Everything else (`identitySecret`, `value`, the Merkle path) stays private.

### Context binding (anti front-running)

`signalHash` carries a caller-chosen context — recipient address, session id, or tx digest.
In Groth16 a public input is only bound if it appears in a constraint, so a quadratic
binding (`signalHash * signalHash`) pins it. Without it, a mempool observer could lift your
proof and replay it in a different context. `npm run prove:check` demonstrates end-to-end
that tampering **any** public signal (including `signalHash`) after proving fails verification.

### Soundness is tested, not assumed

`npm test` runs 9 witness tests: valid + boundary pass; under-threshold, oversized value
(> 2^64), tampered nullifier, tampered root, and a forged leaf all **fail** as they must.
That forged-leaf test is the trustless property — you cannot lie about `value`.

## Why it's trustless (the key property)

The Merkle tree is built by an indexer from **public CKB chain state**, deterministically —
anyone can reproduce the root. A prover therefore **cannot forge `value`**: feeding a wrong
value produces a leaf that is not in the tree, so step 3 fails. This is what lets us drop
Sismo's trusted Commitment Mapper entirely. See `ATTRIBUTION.md`.

## Build

Requires Node ≥ 18 and the `circom` compiler (installed separately — it's a Rust binary).

```bash
# 1. install the circom compiler (once, globally)
#    macOS/Linux:
curl -L https://github.com/iden3/circom/releases/latest/download/circom-macos-amd64 -o /usr/local/bin/circom && chmod +x /usr/local/bin/circom
#    or build from source: https://docs.circom.io/getting-started/installation/

# 2. install JS deps
npm install

# 3. run the circuit tests (compiles + checks constraints bind correctly)
npm test

# 4. compile + trusted setup + export the verification key
npm run compile          # → build/holdproof/holdproof.wasm, .r1cs
npm run setup            # → build/holdproof/holdproof.zkey   (downloads ptau)
npm run vkey             # → build/holdproof/holdproof.vkey.json
```

## Trusted setup

Groth16 needs a per-circuit setup. Circomkit runs the Powers-of-Tau (phase 1, universal,
downloaded) + phase-2 contribution automatically on `npm run setup`.

> ⚠️ **Testnet only.** The default setup uses a single local contribution. Before any
> mainnet use, the phase-2 `.zkey` must come from a multi-party ceremony (see Semaphore's
> 1,500-participant ceremony as the reference). This is documented as a mainnet prerequisite
> in the grant deliverables, not glossed over.

## Artifacts → who consumes them

```
holdproof.vkey.json ──► holdproof-scripts   (on-chain verifier via groth16-ckb)
holdproof.wasm      ──► holdproof-app / backend  (witness generation)
holdproof.zkey      ──► holdproof-app / backend  (proof generation)
```

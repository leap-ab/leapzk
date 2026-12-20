# Attribution

HoldProof's on-chain verifier is a fork of **groth16-ckb** by Cecilia Mulandi
(https://github.com/CECILIA-MULANDI/groth16-ckb), MIT OR Apache-2.0. As is this repo.

## Reused verbatim (the hard, audited-path cryptography)

- `crates/verifier-core` — Groth16/BN254 pairing verification for CKB-VM.
- `crates/wire-decode` — Molecule → arkworks byte-buffer bridge.
- `crates/groth16-schema` — generated Molecule types for the wire format.
- `schemas/groth16.mol` — the wire-format schema.
- `.cargo/config.toml`, the riscv build recipe — the non-trivial work of
  compiling arkworks BN254 to `riscv64imac-unknown-none-elf`, no_std, panic=abort.

## What HoldProof adds (our work)

- `crates/holdproof-type` — forked from groth16-ckb's generic `ckb-script`.
  The upstream script is a bare proof verifier that gates *spends* and enforces no
  application policy. HoldProof instead gates the **creation** of an attestation
  cell and adds policy on the verified public inputs:
    * exactly five public inputs in HoldProof's circuit order;
    * the cell `data` must equal the public inputs (public on-chain record);
    * `signalHash` must equal the cell's lock-hash reduced into the scalar field
      (recipient context binding → anti front-running).

## Build note

Upstream builds with `-C target-feature=-a` (a pre-CKB2023 workaround for a ckb-vm
that could not decode the RISC-V atomic extension). HoldProof targets CKB-VM v2
(CKB2023), which decodes atomics natively, so we build with atomics enabled — this
is also what lets the `bytes` crate's `Arc` refcounts link without an atomic shim.

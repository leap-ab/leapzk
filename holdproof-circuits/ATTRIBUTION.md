# Attribution

HoldProof studies and reuses prior open-source zero-knowledge work. All of it is MIT
licensed, as is this repository.

## Sismo — `hydra-s1-zkps` / `hydra-s3-zkps` (MIT)
https://github.com/sismo-core/hydra-s1-zkps

- `circuits/common/merkle.circom` is adapted from Sismo's
  `circuits/common/verify-merkle-path.circom`.
- The nullifier construction in `circuits/holdproof.circom`
  (`Poseidon(Poseidon(secret, 1), externalNullifier)`) and the 252-bit range-check
  guard on the value comparison follow Sismo's `hydra-s1.circom`.

**What we deliberately did NOT reuse**, and why:

- `verify-hydra-commitment.circom` (the Commitment Mapper / EdDSA receipt check).
  Sismo's privacy depends on a trusted off-chain signer. HoldProof removes it: the
  Merkle tree is built deterministically from public CKB chain state, so no trusted
  party is needed to attest ownership.
- The two-level registry/accounts tree and the source→destination account model.
  HoldProof collapses these to a single tree and a single actor.

## Tornado Cash — `tornado-core` (MIT)
https://github.com/tornadocash/tornado-core

Sismo's Merkle path verifier is itself credited to Tornado Cash; the `PositionSwitcher`
pattern originates there.

## circomlib (GPL-3.0 for some parts / MIT headers vary)
https://github.com/iden3/circomlib

`Poseidon`, `Num2Bits`, and `GreaterEqThan` are used as library gadgets.

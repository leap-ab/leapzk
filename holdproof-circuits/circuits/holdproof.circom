pragma circom 2.1.6;

// HoldProof — unlinkable holder attestation for CKB.
//
// Proves: "I control a registered commitment whose bound value is >= threshold",
// revealing ONLY a nullifier. The verifier learns a distinct holder cleared the bar,
// not which one and not the exact amount.
//
// Trust model: the Merkle tree is built deterministically from PUBLIC CKB chain state
// by an indexer anyone can reproduce. A prover therefore cannot forge `value`: a wrong
// value yields a leaf that is not in the tree, so Merkle inclusion fails. No trusted
// Commitment Mapper (unlike Sismo's Hydra scheme) is required.
//
// Reuses the Merkle gadget and nullifier construction studied from Sismo hydra-s1 (MIT).
//
// --- Binding of public signals (Groth16 soundness) ---
// A Groth16 proof only binds a public input if that input appears in at least one
// constraint (otherwise its verification-key IC coefficient is zero and the input can be
// swapped freely after the fact). Every public signal below is therefore constrained:
//   merkleRoot        -> VerifyMerklePath
//   threshold         -> GreaterEqThan
//   externalNullifier -> nullifier hash
//   nullifier         -> equality check
//   signalHash        -> quadratic binding constraint (see end). This binds the proof to
//                        a caller-chosen context (e.g. recipient address / session id),
//                        preventing a mempool observer from stealing and replaying it.

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/bitify.circom";
include "common/merkle.circom";

// treeHeight : Merkle tree depth (2^treeHeight leaves).
// valueBits  : bit-width for value/threshold comparison. CKB amounts (shannons) fit in
//              64 bits with headroom (total supply < 2^62), so 64 is safe and cheap.
template HoldProof(treeHeight, valueBits) {
    // ---------- private witness ----------
    signal input identitySecret;              // only the holder knows this (>= 256-bit random)
    signal input value;                        // value bound to the commitment at registration
    signal input pathElements[treeHeight];
    signal input pathIndices[treeHeight];

    // ---------- public ----------
    signal input merkleRoot;                   // snapshot root (also anchored on-chain)
    signal input threshold;                    // "prove >= threshold"
    signal input externalNullifier;            // domain separator (per app / per epoch)
    signal input signalHash;                   // bound context: recipient / session / tx digest
    signal input nullifier;                    // revealed output, checked below

    // 1. identityCommitment = Poseidon(identitySecret)
    component idc = Poseidon(1);
    idc.inputs[0] <== identitySecret;

    // 2. leaf = Poseidon(identityCommitment, value)
    //    — exactly how the off-chain indexer constructs every leaf.
    component leaf = Poseidon(2);
    leaf.inputs[0] <== idc.out;
    leaf.inputs[1] <== value;

    // 3. Merkle inclusion: the leaf is in the published snapshot.
    component mp = VerifyMerklePath(treeHeight);
    mp.leaf <== leaf.out;
    mp.root <== merkleRoot;
    for (var i = 0; i < treeHeight; i++) {
        mp.pathElements[i] <== pathElements[i];
        mp.pathIndices[i] <== pathIndices[i];
    }

    // 4. value >= threshold.
    //    Both operands are range-checked to `valueBits` (a) to keep GreaterEqThan sound
    //    — it requires inputs < 2^valueBits — and (b) to reject any out-of-range value a
    //    malicious witness might supply. Num2Bits also hard-fails on field wraparound.
    component vBits = Num2Bits(valueBits);
    vBits.in <== value;
    component tBits = Num2Bits(valueBits);
    tBits.in <== threshold;

    component geq = GreaterEqThan(valueBits);
    geq.in[0] <== value;
    geq.in[1] <== threshold;
    geq.out === 1;

    // 5. nullifier = Poseidon(Poseidon(identitySecret, 1), externalNullifier)
    //    One stable nullifier per identity per externalNullifier → sybil resistance,
    //    while revealing nothing about which leaf was used.
    component secretHasher = Poseidon(2);
    secretHasher.inputs[0] <== identitySecret;
    secretHasher.inputs[1] <== 1;

    component nullifierHasher = Poseidon(2);
    nullifierHasher.inputs[0] <== secretHasher.out;
    nullifierHasher.inputs[1] <== externalNullifier;
    nullifierHasher.out === nullifier;

    // 6. Bind signalHash into the constraint system so the proof is non-malleable w.r.t.
    //    the context. Without this quadratic constraint the public input would be free to
    //    swap after proving (zero IC coefficient). This is Semaphore's signal-binding trick.
    signal signalHashSquared;
    signalHashSquared <== signalHash * signalHash;
}

pragma circom 2.1.6;

// Merkle inclusion proof over a Poseidon(2) binary tree.
//
// Adapted from Sismo `hydra-s1-zkps` (MIT) →
//   circuits/common/verify-merkle-path.circom
// which that file itself credits as "Highly inspired from Tornado Cash" (MIT).
// See ../../ATTRIBUTION.md.

include "circomlib/circuits/poseidon.circom";

// if s == 0 returns [in[0], in[1]]
// if s == 1 returns [in[1], in[0]]
template PositionSwitcher() {
    signal input in[2];
    signal input s;
    signal output out[2];

    s * (1 - s) === 0;
    out[0] <== (in[1] - in[0]) * s + in[0];
    out[1] <== (in[0] - in[1]) * s + in[1];
}

// Verifies a Merkle path for a given leaf and root.
// pathIndices[i] is a 0/1 selector: 0 = sibling on the right, 1 = sibling on the left.
template VerifyMerklePath(levels) {
    signal input leaf;
    signal input root;
    signal input pathElements[levels];
    signal input pathIndices[levels];

    component selectors[levels];
    component hashers[levels];
    signal computedPath[levels];

    for (var i = 0; i < levels; i++) {
        selectors[i] = PositionSwitcher();
        selectors[i].in[0] <== i == 0 ? leaf : computedPath[i - 1];
        selectors[i].in[1] <== pathElements[i];
        selectors[i].s <== pathIndices[i];

        hashers[i] = Poseidon(2);
        hashers[i].inputs[0] <== selectors[i].out[0];
        hashers[i].inputs[1] <== selectors[i].out[1];
        computedPath[i] <== hashers[i].out;
    }

    root === computedPath[levels - 1];
}

// End-to-end proof check: generate a real Groth16 proof and verify that every
// public signal is cryptographically bound (tampering any one makes verification fail).
// This is what a witness test cannot show — in particular it proves the signalHash
// context-binding (anti front-running) actually bites at the proof layer.
import { readFile } from "node:fs/promises";
import * as snarkjs from "snarkjs";
import { buildPoseidon } from "circomlibjs";

const WASM = "build/holdproof/holdproof_js/holdproof.wasm";
const ZKEY = "build/holdproof/groth16_pkey.zkey";
const VKEY = "build/holdproof/groth16_vkey.json";
const TREE = 20;

const poseidon = await buildPoseidon();
const H = (xs) => BigInt(poseidon.F.toString(poseidon(xs)));

function build(secret, value, threshold, externalNullifier, signalHash) {
  const idc = H([secret]);
  const leaf = H([idc, value]);
  const zeros = [0n];
  for (let i = 1; i < TREE; i++) zeros[i] = H([zeros[i - 1], zeros[i - 1]]);
  const pathElements = [], pathIndices = [];
  let node = leaf;
  for (let i = 0; i < TREE; i++) {
    pathElements[i] = zeros[i].toString();
    pathIndices[i] = 0;
    node = H([node, zeros[i]]);
  }
  const secretHash = H([secret, 1n]);
  const nullifier = H([secretHash, externalNullifier]);
  return {
    identitySecret: secret.toString(),
    value: value.toString(),
    pathElements,
    pathIndices,
    merkleRoot: node.toString(),
    threshold: threshold.toString(),
    externalNullifier: externalNullifier.toString(),
    signalHash: signalHash.toString(),
    nullifier: nullifier.toString(),
  };
}

// Public signal order follows circuits.json "pubs".
const PUBS = ["merkleRoot", "threshold", "externalNullifier", "signalHash", "nullifier"];

const input = build(12345n, 2000n, 1000n, 42n, 0xcafen);
const vkey = JSON.parse(await readFile(VKEY, "utf8"));

console.log("Generating proof (signalHash = 0xcafe)...");
const { proof, publicSignals } = await snarkjs.groth16.fullProve(input, WASM, ZKEY);

const ok = await snarkjs.groth16.verify(vkey, publicSignals, proof);
console.log(`\n[baseline] untouched proof verifies: ${ok}`);
if (!ok) { console.error("FAIL: honest proof did not verify"); process.exit(1); }

let allBound = true;
for (let i = 0; i < publicSignals.length; i++) {
  const tampered = [...publicSignals];
  tampered[i] = (BigInt(tampered[i]) + 1n).toString(); // flip this public signal
  const res = await snarkjs.groth16.verify(vkey, tampered, proof);
  const bound = res === false;
  allBound &&= bound;
  console.log(`[bind] ${PUBS[i].padEnd(17)} tampered → verify=${res}  ${bound ? "BOUND ✓" : "NOT BOUND ✗"}`);
}

console.log(`\nsignalHash binding (anti front-running): ${allBound ? "CONFIRMED" : "BROKEN"}`);
process.exit(allBound ? 0 : 1);

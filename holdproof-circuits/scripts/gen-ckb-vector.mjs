// Generate a CKB integration-test vector for holdproof-scripts.
//
// Produces a real circom/snarkjs proof whose `signalHash` public input is bound
// to a FIXED recipient lock script, exactly as the on-chain HoldProof type script
// requires: signalHash == Fr::from_le_bytes_mod_order(ckb_script_hash(lock)).
//
// Writes vkey.json, proof.json, public.json and lock.json into
//   ../holdproof-scripts/integration-tests/vectors/
// which the Rust ckb-testtool integration test consumes. Self-contained after
// generation: the Rust test needs these files, not this script or snarkjs.
import { readFile, writeFile, mkdir, copyFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import * as snarkjs from "snarkjs";
import { buildPoseidon } from "circomlibjs";
import { ccc } from "@ckb-ccc/core";

const HERE = dirname(fileURLToPath(import.meta.url));
const CIRCUITS = resolve(HERE, "..");
// OUT_DIR env overrides the output dir (used for the testnet mint vector);
// defaults to the committed integration-test vectors.
const OUT = process.env.OUT_DIR
  ? resolve(process.env.OUT_DIR)
  : resolve(CIRCUITS, "../holdproof-scripts/integration-tests/vectors");

const WASM = resolve(CIRCUITS, "build/holdproof/holdproof_js/holdproof.wasm");
const ZKEY = resolve(CIRCUITS, "build/holdproof/groth16_pkey.zkey");
const VKEY = resolve(CIRCUITS, "build/holdproof/groth16_vkey.json");

const TREE = 20;
// BN254 scalar field modulus r.
const R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

// Recipient lock. Defaults to a fixed dummy (for the offline integration test).
// For the testnet mint, LOCK_* env vars inject the real deployer lock so the
// proof's signalHash binds to the actual on-chain recipient.
const LOCK = process.env.LOCK_CODE_HASH
  ? {
      codeHash: process.env.LOCK_CODE_HASH,
      hashType: process.env.LOCK_HASH_TYPE || "type",
      args: process.env.LOCK_ARGS || "0x",
    }
  : {
      codeHash: "0x" + "11".repeat(32),
      hashType: "type",
      args: "0x",
    };

function leBytesToFieldHex(hex) {
  // Interpret the 32 CKB-hash bytes little-endian (matching Rust
  // Fr::from_le_bytes_mod_order), reduce mod r.
  const bytes = hex.slice(2).match(/.{2}/g).map((h) => BigInt("0x" + h));
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) v = v * 256n + bytes[i]; // b[31]..b[0] => LE
  return (v % R).toString();
}

const poseidon = await buildPoseidon();
const H = (xs) => BigInt(poseidon.F.toString(poseidon(xs)));

function buildInputs(secret, value, threshold, externalNullifier, signalHash) {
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

const lockHash = ccc.Script.from(LOCK).hash();
const signalHash = leBytesToFieldHex(lockHash);
console.log(`recipient lock hash: ${lockHash}`);
console.log(`signalHash (Fr):     ${signalHash}`);

const input = buildInputs(12345n, 2000n, 1000n, 42n, BigInt(signalHash));
console.log("generating proof...");
const { proof, publicSignals } = await snarkjs.groth16.fullProve(input, WASM, ZKEY);

// Sanity: public signal order must be [merkleRoot, threshold, externalNullifier, signalHash, nullifier].
if (publicSignals[3] !== signalHash) {
  throw new Error(`publicSignals[3] (${publicSignals[3]}) != signalHash (${signalHash}); check pub order`);
}

await mkdir(OUT, { recursive: true });
await copyFile(VKEY, resolve(OUT, "vkey.json"));
await writeFile(resolve(OUT, "proof.json"), JSON.stringify(proof, null, 2));
await writeFile(resolve(OUT, "public.json"), JSON.stringify(publicSignals, null, 2));
await writeFile(resolve(OUT, "lock.json"), JSON.stringify({ ...LOCK, scriptHash: lockHash }, null, 2));
console.log(`wrote vectors to ${OUT}`);
process.exit(0);

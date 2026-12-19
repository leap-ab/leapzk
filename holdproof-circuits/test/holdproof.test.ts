import { Circomkit } from "circomkit";
import type { WitnessTester } from "circomkit";
import { buildPoseidon } from "circomlibjs";

const TREE = 20;
const VALUE_BITS = 64;
const circomkit = new Circomkit({ verbose: false });

type In = {
  identitySecret: bigint;
  value: bigint;
  pathElements: bigint[];
  pathIndices: number[];
  merkleRoot: bigint;
  threshold: bigint;
  externalNullifier: bigint;
  signalHash: bigint;
  nullifier: bigint;
};

describe("HoldProof", () => {
  let circuit: WitnessTester<
    [
      "identitySecret",
      "value",
      "pathElements",
      "pathIndices",
      "merkleRoot",
      "threshold",
      "externalNullifier",
      "signalHash",
      "nullifier"
    ]
  >;
  let poseidon: any;

  // Poseidon over bigint inputs, returned as a bigint field element.
  const H = (xs: bigint[]): bigint => BigInt(poseidon.F.toString(poseidon(xs)));

  before(async () => {
    poseidon = await buildPoseidon();
    circuit = await circomkit.WitnessTester("holdproof", {
      file: "holdproof",
      template: "HoldProof",
      params: [TREE, VALUE_BITS],
      pubs: ["merkleRoot", "threshold", "externalNullifier", "signalHash", "nullifier"],
    });
  });

  // Build a witness where our leaf sits at index 0 and every sibling is the
  // root of an empty subtree — mirrors exactly how the indexer will hash leaves.
  function build(
    secret: bigint,
    value: bigint,
    threshold: bigint,
    externalNullifier: bigint,
    signalHash: bigint = 7777n
  ): In {
    const identityCommitment = H([secret]);
    const leaf = H([identityCommitment, value]);

    const zeros: bigint[] = [0n];
    for (let i = 1; i < TREE; i++) zeros[i] = H([zeros[i - 1], zeros[i - 1]]);

    const pathElements: bigint[] = [];
    const pathIndices: number[] = [];
    let node = leaf;
    for (let i = 0; i < TREE; i++) {
      pathElements[i] = zeros[i];
      pathIndices[i] = 0; // our node is always the left child here
      node = H([node, zeros[i]]);
    }
    const merkleRoot = node;

    const secretHash = H([secret, 1n]);
    const nullifier = H([secretHash, externalNullifier]);

    return {
      identitySecret: secret,
      value,
      pathElements,
      pathIndices,
      merkleRoot,
      threshold,
      externalNullifier,
      signalHash,
      nullifier,
    };
  }

  it("accepts a valid proof where value >= threshold", async () => {
    await circuit.expectPass(build(12345n, 2000n, 1000n, 42n));
  });

  it("accepts the boundary value == threshold", async () => {
    await circuit.expectPass(build(12345n, 1000n, 1000n, 42n));
  });

  it("accepts a realistic CKB amount (shannons, ~fits valueBits)", async () => {
    // 10,000 CKB = 10_000 * 1e8 shannons; threshold 1,000 CKB.
    await circuit.expectPass(build(12345n, 1_000_000_000_000n, 100_000_000_000n, 42n));
  });

  it("rejects when value < threshold", async () => {
    await circuit.expectFail(build(12345n, 500n, 1000n, 42n));
  });

  it("rejects a value that exceeds the value-bit range (2^64)", async () => {
    // Leaf/root are internally consistent, but Num2Bits(64) must reject the oversized value.
    await circuit.expectFail(build(12345n, 2n ** 64n, 1000n, 42n));
  });

  it("rejects a tampered nullifier", async () => {
    const input = build(12345n, 2000n, 1000n, 42n);
    input.nullifier = input.nullifier + 1n;
    await circuit.expectFail(input);
  });

  it("rejects a tampered merkle root", async () => {
    const input = build(12345n, 2000n, 1000n, 42n);
    input.merkleRoot = input.merkleRoot + 1n;
    await circuit.expectFail(input);
  });

  it("rejects a leaf not in the tree (secret inconsistent with the path)", async () => {
    const input = build(12345n, 2000n, 1000n, 42n);
    input.identitySecret = 99999n; // changes the leaf → breaks the committed root
    await circuit.expectFail(input);
  });

  it("accepts with an arbitrary bound signalHash (context binding is logic-neutral)", async () => {
    await circuit.expectPass(build(12345n, 2000n, 1000n, 42n, 0xdeadbeefn));
  });
});

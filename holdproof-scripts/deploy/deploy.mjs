// Deploy a data file as a CKB cell on Pudge testnet, locked by our deploy key so
// the capacity is reclaimable. Records the out-point + data hash in deployment.json.
//
// Usage:
//   node deploy.mjs ../script/target/riscv64imac-unknown-none-elf/release/holdproof-type  script
//   node deploy.mjs ../integration-tests/vectors/vk.bin                                    vk
import { ccc } from "@ckb-ccc/core";
import { readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const HERE = dirname(fileURLToPath(import.meta.url));
const [, , dataPath, label] = process.argv;
if (!dataPath || !label) {
  console.error("usage: node deploy.mjs <data-file> <label>");
  process.exit(1);
}

const client = new ccc.ClientPublicTestnet();
const { privateKey } = JSON.parse(
  await readFile(resolve(HERE, ".secret/testnet-key.json"), "utf8"),
);
const signer = new ccc.SignerCkbPrivateKey(client, privateKey);
const lock = (await signer.getRecommendedAddressObj()).script;

const data = new Uint8Array(await readFile(resolve(HERE, dataPath)));
const dataHash = ccc.hashCkb(data);

// Minimal (occupied) capacity in shannons: 8 (capacity field) + lock script size
// (secp256k1 = 53 bytes) + data length, × 1e8. capacity == occupied is a valid cell.
const LOCK_BYTES = 53;
const capacity = BigInt(8 + LOCK_BYTES + data.length) * 100_000_000n;

console.log(`deploying "${label}": ${data.length} bytes -> ${capacity / 100_000_000n} CKB locked`);

const tx = ccc.Transaction.from({
  outputs: [{ lock, capacity }],
  outputsData: [data],
});
await tx.completeInputsByCapacity(signer);
await tx.completeFeeBy(signer, 1000n); // ~1000 shannons/byte fee
const txHash = await signer.sendTransaction(tx);
console.log(`sent: ${txHash}`);
await client.waitTransaction(txHash);
console.log("confirmed.");

// Append to deployment.json
const recordPath = resolve(HERE, "deployment.json");
let record = {};
try {
  record = JSON.parse(await readFile(recordPath, "utf8"));
} catch {}
record[label] = {
  txHash,
  index: 0,
  dataHash,
  size: data.length,
  explorer: `https://pudge.explorer.nervos.org/transaction/${txHash}`,
};
await writeFile(recordPath, JSON.stringify(record, null, 2));
console.log(`recorded in deployment.json`);
console.log(`explorer: ${record[label].explorer}`);
process.exit(0);

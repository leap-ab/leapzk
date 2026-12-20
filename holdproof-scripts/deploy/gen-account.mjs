// Generate a dedicated raw-key TESTNET account for deploying HoldProof.
// Saves the key to .secret/testnet-key.json (gitignored) and prints the address.
//
// ⚠️ TESTNET ONLY. Never fund this key with mainnet CKB or reuse it anywhere real.
import { ccc } from "@ckb-ccc/core";
import { randomBytes } from "node:crypto";
import { writeFile, readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const HERE = dirname(fileURLToPath(import.meta.url));
const KEY_PATH = resolve(HERE, ".secret/testnet-key.json");

const client = new ccc.ClientPublicTestnet();

// Reuse an existing key if we already made one, so re-running is idempotent.
let privateKey;
try {
  privateKey = JSON.parse(await readFile(KEY_PATH, "utf8")).privateKey;
  console.log("(reusing existing .secret/testnet-key.json)");
} catch {
  privateKey = "0x" + randomBytes(32).toString("hex");
}

const signer = new ccc.SignerCkbPrivateKey(client, privateKey);
const address = await signer.getRecommendedAddress();

await writeFile(KEY_PATH, JSON.stringify({ privateKey, address }, null, 2));

console.log("\n=== HoldProof testnet deploy account ===");
console.log("address:     ", address);
console.log("private key: ", privateKey);
console.log("saved to:    ", KEY_PATH, "(gitignored)");
console.log("\nFund this ADDRESS at https://faucet.nervos.org/ (10,000 CKB per claim).");
console.log("Deploying the ~85 KB script needs ~86,000 CKB → ~9 claims.");
process.exit(0);

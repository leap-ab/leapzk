// Pre-deploy checklist. Broadcasts nothing. Verifies:
//   1. the deploy account balance on Pudge,
//   2. all on-disk artifacts exist and their sizes,
//   3. a full dry-run build of each deploy tx (capacity + fee + input coverage),
//      so any CCC/capacity error surfaces BEFORE we spend funds.
import { ccc } from "@ckb-ccc/core";
import { readFile, stat } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const HERE = dirname(fileURLToPath(import.meta.url));
const SCRIPT_BIN = resolve(
  HERE,
  "../script/target/riscv64imac-unknown-none-elf/release/holdproof-type",
);
const VK_BIN = resolve(HERE, "../integration-tests/vectors/vk.bin");

const client = new ccc.ClientPublicTestnet();
const { privateKey, address } = JSON.parse(
  await readFile(resolve(HERE, ".secret/testnet-key.json"), "utf8"),
);
const signer = new ccc.SignerCkbPrivateKey(client, privateKey);
const lock = (await signer.getRecommendedAddressObj()).script;

const CKB = (shannons) => `${Number(shannons) / 1e8} CKB`;
let ok = true;
const check = (name, pass, detail = "") => {
  console.log(`  [${pass ? "x" : " "}] ${name}${detail ? " — " + detail : ""}`);
  if (!pass) ok = false;
};

console.log("\n=== balance ===");
const balance = await signer.getBalance();
console.log(`  address: ${address}`);
console.log(`  balance: ${CKB(balance)}`);

console.log("\n=== artifacts ===");
let binSize = 0,
  vkSize = 0;
try {
  binSize = (await stat(SCRIPT_BIN)).size;
  check("script binary present", true, `${binSize} bytes`);
} catch {
  check("script binary present", false, "run scripts/build.sh");
}
try {
  vkSize = (await stat(VK_BIN)).size;
  check("vk.bin present", true, `${vkSize} bytes`);
} catch {
  check("vk.bin present", false, "run cargo run -p host --bin dump_molecule");
}

// Capacity needs (occupied = 8 + 53-byte secp256k1 lock + data), reclaimable.
const LOCK_BYTES = 53;
const cap = (dataLen) => BigInt(8 + LOCK_BYTES + dataLen) * 100_000_000n;
const vkCap = cap(vkSize);
const scriptCap = cap(binSize);
console.log("\n=== capacity plan ===");
console.log(`  VK cell needs:     ${CKB(vkCap)}`);
console.log(`  script cell needs: ${CKB(scriptCap)}`);
console.log(`  (both reclaimable by consuming the cells later)`);

// Dry-run tx builds (build + fund + fee, but DO NOT send).
async function dryRun(label, data, capacity) {
  try {
    const tx = ccc.Transaction.from({ outputs: [{ lock, capacity }], outputsData: [data] });
    await tx.completeInputsByCapacity(signer);
    await tx.completeFeeBy(signer, 1000n);
    const inputs = await tx.getInputsCapacity(client);
    const outputs = tx.getOutputsCapacity();
    check(`dry-run ${label}`, true, `inputs ${CKB(inputs)} cover outputs ${CKB(outputs)} + fee`);
    return true;
  } catch (e) {
    check(`dry-run ${label}`, false, String(e.message || e).split("\n")[0]);
    return false;
  }
}

console.log("\n=== dry-run transaction builds (nothing sent) ===");
if (vkSize) await dryRun("VK cell deploy", new Uint8Array(await readFile(VK_BIN)), vkCap);
if (binSize && balance >= scriptCap)
  await dryRun("script cell deploy", new Uint8Array(await readFile(SCRIPT_BIN)), scriptCap);
else if (binSize)
  check("dry-run script cell deploy", false, `need ${CKB(scriptCap)}, have ${CKB(balance)}`);

console.log(`\n=== ${ok ? "ALL CHECKS PASSED — safe to deploy" : "ISSUES FOUND — do not deploy yet"} ===\n`);
process.exit(ok ? 0 : 1);

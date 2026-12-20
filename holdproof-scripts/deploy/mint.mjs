// Mint a HoldProof attestation cell on Pudge testnet.
//
// Output cell: type = holdproof-type (code_hash = deployed script data hash,
// args = deployed VK data hash), lock = recipient (our deploy address),
// data = the 5 public inputs. The proof rides in WitnessArgs.output_type.
// Cell deps: the deployed script cell + VK cell. The type script runs on the
// OUTPUT (creation), verifies the proof, and enforces the HoldProof policy.
import { ccc } from "@ckb-ccc/core";
import { readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const HERE = dirname(fileURLToPath(import.meta.url));
const client = new ccc.ClientPublicTestnet();
const { privateKey } = JSON.parse(
  await readFile(resolve(HERE, ".secret/testnet-key.json"), "utf8"),
);
const signer = new ccc.SignerCkbPrivateKey(client, privateKey);
const recipientLock = (await signer.getRecommendedAddressObj()).script;

const dep = JSON.parse(await readFile(resolve(HERE, "deployment.json"), "utf8"));
const witnessMolecule = new Uint8Array(await readFile(resolve(HERE, "mint-vector/witness.bin")));
const cellData = new Uint8Array(await readFile(resolve(HERE, "mint-vector/data.bin")));

const typeScript = ccc.Script.from({
  codeHash: dep.script.dataHash, // data hash of the deployed 99 KB verifier
  hashType: "data1", // VM v1 — our binary has no atomics, runs on any VM
  args: dep.vk.dataHash, // the script matches the VK cell_dep by this data hash
});

// Occupied capacity (bytes): 8 + lock(53) + type(32+1+32=65) + data(160) = 286.
const capacity = BigInt(8 + 53 + 65 + cellData.length) * 100_000_000n;

const tx = ccc.Transaction.from({
  outputs: [{ lock: recipientLock, type: typeScript, capacity }],
  outputsData: [ccc.hexFrom(cellData)],
});
tx.addCellDeps(
  ccc.CellDep.from({
    outPoint: { txHash: dep.script.txHash, index: dep.script.index },
    depType: "code",
  }),
  ccc.CellDep.from({
    outPoint: { txHash: dep.vk.txHash, index: dep.vk.index },
    depType: "code",
  }),
);

await tx.completeInputsByCapacity(signer);

// Put the proof in witness[0].output_type (the attestation output is index 0)
// BEFORE completeFeeBy, so the fee accounts for the 322-byte proof witness, and
// preserving the lock slot the signer will fill. (Setting it in Transaction.from
// gets clobbered by signing; setting it after completeFeeBy underfunds the fee.)
const w0 = tx.getWitnessArgsAt(0) ?? ccc.WitnessArgs.from({});
tx.setWitnessArgsAt(
  0,
  ccc.WitnessArgs.from({
    lock: w0.lock,
    inputType: w0.inputType,
    outputType: ccc.hexFrom(witnessMolecule),
  }),
);

await tx.completeFeeBy(signer, 1000n);

console.log("minting attestation cell...");
const txHash = await signer.sendTransaction(tx);
console.log(`sent: ${txHash}`);
await client.waitTransaction(txHash);
console.log("confirmed.");

dep.attestation = {
  txHash,
  index: 0,
  recipientLockHash: recipientLock.hash(),
  explorer: `https://pudge.explorer.nervos.org/transaction/${txHash}`,
};
await writeFile(resolve(HERE, "deployment.json"), JSON.stringify(dep, null, 2));
console.log(`\nATTESTATION MINTED`);
console.log(`explorer: ${dep.attestation.explorer}`);
process.exit(0);

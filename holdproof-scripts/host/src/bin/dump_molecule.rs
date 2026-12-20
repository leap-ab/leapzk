// Emit the Molecule-encoded byte blobs the CKB deploy tooling broadcasts:
//   vk.bin      — Groth16VerifyingKey  (goes into the VK cell_dep's data)
//   witness.bin — Groth16Witness       (goes into WitnessArgs.output_type)
//   data.bin    — the 5 public inputs  (goes into the attestation cell's data)
//
// Reads the snarkjs vectors in ../integration-tests/vectors/ produced by
// holdproof-circuits/scripts/gen-ckb-vector.mjs. Run: `cargo run -p host --bin dump_molecule`.
use std::fs;
use std::path::PathBuf;

fn main() {
    // VECTORS_DIR env overrides the vector dir (used for the testnet mint vector).
    let dir = match std::env::var("VECTORS_DIR") {
        Ok(d) => PathBuf::from(d),
        Err(_) => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../integration-tests/vectors"),
    };
    let read = |name: &str| fs::read_to_string(dir.join(name)).expect(name);

    let vk = host::parse_vk(&read("vkey.json"));
    let proof = host::parse_proof(&read("proof.json"));
    let pi = host::parse_public_inputs(&read("public.json"));

    let vk_bin = host::encode_vk_molecule(&vk);
    let witness_bin = host::encode_witness_molecule(&proof, &pi);
    let data_bin = host::public_inputs_to_cell_data(&pi);

    fs::write(dir.join("vk.bin"), &vk_bin).expect("write vk.bin");
    fs::write(dir.join("witness.bin"), &witness_bin).expect("write witness.bin");
    fs::write(dir.join("data.bin"), &data_bin).expect("write data.bin");

    println!("wrote to {}", dir.display());
    println!("  vk.bin      {} bytes", vk_bin.len());
    println!("  witness.bin {} bytes", witness_bin.len());
    println!("  data.bin    {} bytes", data_bin.len());
}

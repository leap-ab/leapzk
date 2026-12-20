//! Host-side tooling for HoldProof's CKB integration.
//!
//! Two jobs:
//!   1. Parse snarkjs/circom artifacts (`vkey.json`, `proof.json`, `public.json`)
//!      into arkworks BN254 types.
//!   2. Encode those into the on-chain Molecule wire format (`schemas/groth16.mol`)
//!      consumed by `verifier-core` inside the HoldProof type script.
//!
//! The `encode_vk_molecule` / `encode_witness_molecule` encoders are reused
//! verbatim from groth16-ckb's `host` crate (MIT). See ATTRIBUTION.md.

use core::str::FromStr;

use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_serialize::CanonicalSerialize;
use groth16_schema::{
    Bn254Witness, Byte32, FrVec, G1Compressed, G1Vec, G2Compressed, Groth16VerifyingKey,
    Groth16Witness, ProofBn254, Uint16, VerifyingKeyBn254, VerifyingKeyContent, WitnessContent,
};
use molecule::prelude::{Builder, Entity};
use serde::Deserialize;

const WIRE_VERSION: u16 = 1;

// ---------------------------------------------------------------------------
// snarkjs JSON -> arkworks
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct SnarkjsVk {
    #[serde(rename = "vk_alpha_1")]
    alpha1: Vec<String>,
    #[serde(rename = "vk_beta_2")]
    beta2: Vec<Vec<String>>,
    #[serde(rename = "vk_gamma_2")]
    gamma2: Vec<Vec<String>>,
    #[serde(rename = "vk_delta_2")]
    delta2: Vec<Vec<String>>,
    #[serde(rename = "IC")]
    ic: Vec<Vec<String>>,
}

#[derive(Deserialize)]
struct SnarkjsProof {
    pi_a: Vec<String>,
    pi_b: Vec<Vec<String>>,
    pi_c: Vec<String>,
}

fn fq(s: &str) -> Fq {
    Fq::from_str(s).unwrap_or_else(|_| panic!("invalid Fq decimal: {s}"))
}

// G1 point from snarkjs [x, y, z]; z is always "1" (affine), so it is ignored.
fn g1(coords: &[String]) -> G1Affine {
    G1Affine::new_unchecked(fq(&coords[0]), fq(&coords[1]))
}

// G2 point from snarkjs [[x0,x1],[y0,y1],[z0,z1]]. snarkjs and arkworks both
// represent Fq2 as c0 + c1*u, so the component order maps directly.
fn g2(coords: &[Vec<String>]) -> G2Affine {
    let x = Fq2::new(fq(&coords[0][0]), fq(&coords[0][1]));
    let y = Fq2::new(fq(&coords[1][0]), fq(&coords[1][1]));
    G2Affine::new_unchecked(x, y)
}

/// Parse a snarkjs `vkey.json` string into an arkworks verifying key.
pub fn parse_vk(json: &str) -> ark_groth16::VerifyingKey<Bn254> {
    let v: SnarkjsVk = serde_json::from_str(json).expect("vkey.json parse");
    ark_groth16::VerifyingKey {
        alpha_g1: g1(&v.alpha1),
        beta_g2: g2(&v.beta2),
        gamma_g2: g2(&v.gamma2),
        delta_g2: g2(&v.delta2),
        gamma_abc_g1: v.ic.iter().map(|c| g1(c)).collect(),
    }
}

/// Parse a snarkjs `proof.json` string into an arkworks proof.
pub fn parse_proof(json: &str) -> ark_groth16::Proof<Bn254> {
    let p: SnarkjsProof = serde_json::from_str(json).expect("proof.json parse");
    ark_groth16::Proof {
        a: g1(&p.pi_a),
        b: g2(&p.pi_b),
        c: g1(&p.pi_c),
    }
}

/// Parse a snarkjs `public.json` (array of decimal strings) into field elements.
pub fn parse_public_inputs(json: &str) -> Vec<Fr> {
    let v: Vec<String> = serde_json::from_str(json).expect("public.json parse");
    v.iter()
        .map(|s| Fr::from_str(s).unwrap_or_else(|_| panic!("invalid Fr decimal: {s}")))
        .collect()
}

/// Serialize public inputs to the exact 32-byte-each layout the HoldProof type
/// script expects in the attestation cell's data (no length prefix).
pub fn public_inputs_to_cell_data(public_inputs: &[Fr]) -> Vec<u8> {
    let mut out = Vec::with_capacity(public_inputs.len() * 32);
    for fe in public_inputs {
        out.extend_from_slice(&ark_to_bytes(fe));
    }
    out
}

// ---------------------------------------------------------------------------
// arkworks -> Molecule wire format  (reused from groth16-ckb, MIT)
// ---------------------------------------------------------------------------

fn ark_to_bytes<T: CanonicalSerialize>(value: &T) -> Vec<u8> {
    let mut buf = Vec::with_capacity(value.compressed_size());
    value
        .serialize_compressed(&mut buf)
        .expect("serialize never fails for in-memory writer");
    buf
}

/// Encode an arkworks `VerifyingKey<Bn254>` into the Molecule wire format.
pub fn encode_vk_molecule(vk: &ark_groth16::VerifyingKey<Bn254>) -> Vec<u8> {
    let alpha =
        G1Compressed::from_slice(&ark_to_bytes(&vk.alpha_g1)).expect("alpha_g1 -> 32 bytes");
    let beta = G2Compressed::from_slice(&ark_to_bytes(&vk.beta_g2)).expect("beta_g2 -> 64 bytes");
    let gamma =
        G2Compressed::from_slice(&ark_to_bytes(&vk.gamma_g2)).expect("gamma_g2 -> 64 bytes");
    let delta =
        G2Compressed::from_slice(&ark_to_bytes(&vk.delta_g2)).expect("delta_g2 -> 64 bytes");

    let mut ic_builder = G1Vec::new_builder();
    for point in &vk.gamma_abc_g1 {
        let wrapped =
            G1Compressed::from_slice(&ark_to_bytes(point)).expect("gamma_abc_g1 entry -> 32 bytes");
        ic_builder = ic_builder.push(wrapped);
    }
    let ic_vec = ic_builder.build();

    let bn254 = VerifyingKeyBn254::new_builder()
        .alpha_g1(alpha)
        .beta_g2(beta)
        .gamma_g2(gamma)
        .delta_g2(delta)
        .gamma_abc_g1(ic_vec)
        .build();

    let version =
        Uint16::from_slice(&WIRE_VERSION.to_le_bytes()).expect("WIRE_VERSION fits in 2 bytes");

    Groth16VerifyingKey::new_builder()
        .version(version)
        .content(VerifyingKeyContent::from(bn254))
        .build()
        .as_slice()
        .to_vec()
}

/// Encode an arkworks `Proof<Bn254>` plus its public inputs into the Molecule
/// `Groth16Witness` wire format.
pub fn encode_witness_molecule(proof: &ark_groth16::Proof<Bn254>, public_inputs: &[Fr]) -> Vec<u8> {
    let a = G1Compressed::from_slice(&ark_to_bytes(&proof.a)).expect("proof.a -> 32 bytes");
    let b = G2Compressed::from_slice(&ark_to_bytes(&proof.b)).expect("proof.b -> 64 bytes");
    let c = G1Compressed::from_slice(&ark_to_bytes(&proof.c)).expect("proof.c -> 32 bytes");

    let proof_mol = ProofBn254::new_builder().a(a).b(b).c(c).build();

    let mut pi_builder = FrVec::new_builder();
    for fe in public_inputs {
        let wrapped =
            Byte32::from_slice(&ark_to_bytes(fe)).expect("Fr serializes to 32 canonical bytes");
        pi_builder = pi_builder.push(wrapped);
    }
    let pi_vec = pi_builder.build();

    let bn254 = Bn254Witness::new_builder()
        .proof(proof_mol)
        .public_inputs(pi_vec)
        .build();

    let version =
        Uint16::from_slice(&WIRE_VERSION.to_le_bytes()).expect("WIRE_VERSION fits in 2 bytes");

    Groth16Witness::new_builder()
        .version(version)
        .content(WitnessContent::from(bn254))
        .build()
        .as_slice()
        .to_vec()
}

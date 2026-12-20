#![cfg_attr(not(any(feature = "library", test)), no_std)]
#![cfg_attr(not(test), no_main)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::panic)]

//! HoldProof type script — unlinkable holder attestation for CKB.
//!
//! Semantics (the mirror image of the generic groth16-ckb verifier, which gates
//! *spends*): this type script gates the **creation** of an attestation-receipt
//! cell. A cell carrying this type script may only appear in a transaction's
//! outputs if the accompanying witness proves a valid HoldProof.
//!
//! For every output cell in this script's group we require, via its witness
//! `output_type` (a molecule `Groth16Witness`):
//!   1. a valid Groth16/BN254 proof (delegated to `verifier_core::verify`);
//!   2. exactly `NUM_PUBLIC_INPUTS` public inputs, in circuit order:
//!         [ merkleRoot, threshold, externalNullifier, signalHash, nullifier ];
//!   3. the cell's `data` equals those public inputs concatenated (32 B each),
//!      so the attestation — including the nullifier — is a public on-chain record;
//!   4. `signalHash` is bound to the recipient: it must equal the cell's own lock
//!      script hash reduced into the scalar field. This ties the proof to the
//!      holder of this cell, so a mempool observer cannot steal and replay it.
//!
//! Spending a HoldProof cell is unrestricted in v1 (the group-output loop simply
//! finds nothing to verify on the input side).
//!
//! Scope boundaries (documented, not hidden):
//!   * The verifying key is loaded from a `cell_dep` whose data hash equals the
//!     32-byte script `args` (same pattern as groth16-ckb / secp256k1 sys-script).
//!   * `merkleRoot` legitimacy (that it is a canonical CKB-state snapshot) is NOT
//!     checked here — the attestation records the root it was proven against; a
//!     consumer validates that root, or a phase-2 snapshot-registry cell_dep
//!     anchors it.
//!   * Global nullifier uniqueness (double-attestation prevention across the
//!     chain) is phase 2 via a sparse-Merkle-tree registry cell. v1 publishes the
//!     nullifier on-chain so off-chain consumers can deduplicate.
//!
//! The arkworks/Molecule verification core (`verifier-core`, `wire-decode`,
//! `groth16-schema`) is reused verbatim from groth16-ckb (MIT). See ATTRIBUTION.md.

#[cfg(any(feature = "library", test))]
extern crate alloc;

#[cfg(not(any(feature = "library", test)))]
ckb_std::entry!(program_entry);
#[cfg(not(any(feature = "library", test)))]
ckb_std::default_alloc!();

use alloc::vec::Vec;

use ark_bn254::Fr;
use ark_ff::PrimeField;
use ark_serialize::CanonicalSerialize;

use ckb_std::{
    ckb_constants::Source,
    error::SysError,
    high_level::{
        load_cell_data, load_cell_lock_hash, load_script, load_witness_args,
        look_for_dep_with_data_hash,
    },
};
use verifier_core::VerifyError;
use wire_decode::{decode_vk_to_arkworks, decode_witness_to_arkworks, DecodeError};

const ARGS_LEN: usize = 32;
const FR_LEN: usize = 32;
const PI_PREFIX_LEN: usize = 4; // u32 LE count prefix produced by wire-decode

/// Public inputs in circuit order. Must match `circuits.json` `pubs` in
/// holdproof-circuits exactly.
const NUM_PUBLIC_INPUTS: usize = 5;
const IDX_SIGNAL_HASH: usize = 3; // 0=merkleRoot 1=threshold 2=externalNullifier 3=signalHash 4=nullifier

// ---- Exit codes

// Verification-core failures (match groth16-ckb numbering).
const ERROR_INVALID_VK: i8 = 1;
const ERROR_INVALID_PROOF: i8 = 2;
const ERROR_INVALID_PUBLIC_INPUTS: i8 = 3;
const ERROR_PUBLIC_INPUT_COUNT_MISMATCH: i8 = 4;
const ERROR_VERIFICATION_FAILED: i8 = 5;

// Loading / shape failures.
const ERROR_SCRIPT_LOAD_FAILED: i8 = 10;
const ERROR_BAD_ARGS_LENGTH: i8 = 11;
const ERROR_VK_CELL_NOT_FOUND: i8 = 12;
const ERROR_VK_LOAD_FAILED: i8 = 13;
const ERROR_VK_MOLECULE_DECODE: i8 = 14;
const ERROR_WITNESS_LOAD_FAILED: i8 = 15;
const ERROR_WITNESS_MISSING_OUTPUT_TYPE: i8 = 16;
const ERROR_WITNESS_MOLECULE_DECODE: i8 = 17;
const ERROR_VERSION_MISMATCH: i8 = 18;

// HoldProof policy failures.
const ERROR_PI_COUNT_NOT_FIVE: i8 = 20;
const ERROR_CELL_DATA_LOAD_FAILED: i8 = 21;
const ERROR_CELL_DATA_MISMATCH: i8 = 22;
const ERROR_LOCK_HASH_LOAD_FAILED: i8 = 23;
const ERROR_SIGNAL_BINDING_MISMATCH: i8 = 24;
const ERROR_FIELD_SERIALIZE_FAILED: i8 = 25;

fn vk_decode_err(e: DecodeError) -> i8 {
    match e {
        DecodeError::Molecule => ERROR_VK_MOLECULE_DECODE,
        DecodeError::Version => ERROR_VERSION_MISMATCH,
    }
}

fn witness_decode_err(e: DecodeError) -> i8 {
    match e {
        DecodeError::Molecule => ERROR_WITNESS_MOLECULE_DECODE,
        DecodeError::Version => ERROR_VERSION_MISMATCH,
    }
}

fn verify_err_code(e: VerifyError) -> i8 {
    match e {
        VerifyError::InvalidVk => ERROR_INVALID_VK,
        VerifyError::InvalidProof => ERROR_INVALID_PROOF,
        VerifyError::InvalidPublicInputs => ERROR_INVALID_PUBLIC_INPUTS,
        VerifyError::PublicInputCountMismatch => ERROR_PUBLIC_INPUT_COUNT_MISMATCH,
        VerifyError::VerificationFailed => ERROR_VERIFICATION_FAILED,
    }
}

/// Load the verifying-key bytes from the cell_dep whose data hash == `args`.
fn load_bound_vk_bytes(args: &[u8]) -> Result<Vec<u8>, i8> {
    let idx = look_for_dep_with_data_hash(args).map_err(|e| match e {
        SysError::IndexOutOfBound => ERROR_VK_CELL_NOT_FOUND,
        _ => ERROR_VK_LOAD_FAILED,
    })?;
    load_cell_data(idx, Source::CellDep).map_err(|_| ERROR_VK_LOAD_FAILED)
}

/// Read the molecule `Groth16Witness` for the `i`-th group-output cell from its
/// witness `output_type` field.
fn load_output_proof_bytes(i: usize) -> Result<Vec<u8>, i8> {
    let wa = load_witness_args(i, Source::GroupOutput).map_err(|_| ERROR_WITNESS_LOAD_FAILED)?;
    let output_type = wa
        .output_type()
        .to_opt()
        .ok_or(ERROR_WITNESS_MISSING_OUTPUT_TYPE)?;
    Ok(output_type.raw_data().to_vec())
}

/// The scalar-field image of a 32-byte value (little-endian, reduced mod r),
/// re-serialized compressed (32 bytes LE). Both the on-chain check and the
/// off-chain SDK map `signalHash` through this same reduction, so raw-byte
/// equality is well defined even when the hash exceeds the field modulus.
fn fr_image_le(bytes32: &[u8; 32]) -> Result<[u8; 32], i8> {
    let fr = Fr::from_le_bytes_mod_order(bytes32);
    let mut out = Vec::with_capacity(FR_LEN);
    fr.serialize_compressed(&mut out)
        .map_err(|_| ERROR_FIELD_SERIALIZE_FAILED)?;
    out.as_slice()
        .try_into()
        .map_err(|_| ERROR_FIELD_SERIALIZE_FAILED)
}

/// Validate a single group-output attestation cell at group index `i`.
fn validate_output(i: usize, vk_bytes: &[u8]) -> Result<(), i8> {
    let witness_molecule = load_output_proof_bytes(i)?;

    let (proof_bytes, pi_bytes) =
        decode_witness_to_arkworks(&witness_molecule).map_err(witness_decode_err)?;

    // 1. The proof itself.
    verifier_core::verify(vk_bytes, &proof_bytes, &pi_bytes).map_err(verify_err_code)?;

    // 2. Exactly five public inputs.
    let body = &pi_bytes[PI_PREFIX_LEN..];
    if body.len() != NUM_PUBLIC_INPUTS * FR_LEN {
        return Err(ERROR_PI_COUNT_NOT_FIVE);
    }

    // 3. The cell's data is the public record: it must equal the five public
    //    inputs concatenated (merkleRoot‖threshold‖externalNullifier‖signalHash‖nullifier).
    let cell_data = load_cell_data(i, Source::GroupOutput).map_err(|_| ERROR_CELL_DATA_LOAD_FAILED)?;
    if cell_data.as_slice() != body {
        return Err(ERROR_CELL_DATA_MISMATCH);
    }

    // 4. Context binding: signalHash == Fr(lock_hash of this cell).
    let lock_hash = load_cell_lock_hash(i, Source::GroupOutput)
        .map_err(|_| ERROR_LOCK_HASH_LOAD_FAILED)?;
    let expected_signal = fr_image_le(&lock_hash)?;
    let signal_in_proof = &body[IDX_SIGNAL_HASH * FR_LEN..(IDX_SIGNAL_HASH + 1) * FR_LEN];
    if signal_in_proof != expected_signal {
        return Err(ERROR_SIGNAL_BINDING_MISMATCH);
    }

    Ok(())
}

// Single-threaded shims for the GCC `__sync_*` atomic builtins. CKB-VM has no
// RISC-V 'A' extension and runs single-threaded, so a plain read-modify-write is
// race-free and correct. We build with `-C target-feature=-a,+forced-atomics`,
// which lowers atomics (the `bytes` crate's Arc refcounts) to these libcalls.
#[cfg(target_arch = "riscv64")]
mod atomic_shim {
    #[no_mangle]
    pub unsafe extern "C" fn __sync_fetch_and_add_8(ptr: *mut u64, val: u64) -> u64 {
        let old = *ptr;
        *ptr = old.wrapping_add(val);
        old
    }
    #[no_mangle]
    pub unsafe extern "C" fn __sync_fetch_and_sub_8(ptr: *mut u64, val: u64) -> u64 {
        let old = *ptr;
        *ptr = old.wrapping_sub(val);
        old
    }
    #[no_mangle]
    pub unsafe extern "C" fn __sync_val_compare_and_swap_8(
        ptr: *mut u64,
        oldval: u64,
        newval: u64,
    ) -> u64 {
        let cur = *ptr;
        if cur == oldval {
            *ptr = newval;
        }
        cur
    }
    #[no_mangle]
    pub unsafe extern "C" fn __sync_lock_test_and_set_8(ptr: *mut u64, val: u64) -> u64 {
        let old = *ptr;
        *ptr = val;
        old
    }
    #[no_mangle]
    pub unsafe extern "C" fn __sync_synchronize() {}
}

pub fn program_entry() -> i8 {
    let script = match load_script() {
        Ok(s) => s,
        Err(_) => return ERROR_SCRIPT_LOAD_FAILED,
    };
    let args = script.args().raw_data();
    if args.len() != ARGS_LEN {
        return ERROR_BAD_ARGS_LENGTH;
    }

    // Walk every output in this script's group and validate its attestation.
    // No group outputs (e.g. a pure spend of an existing attestation) => nothing
    // to verify here => success.
    let mut i = 0usize;
    let mut vk_bytes: Option<Vec<u8>> = None;
    loop {
        // Probe whether an i-th group output exists by attempting to load its
        // witness; IndexOutOfBound ends the loop.
        match load_witness_args(i, Source::GroupOutput) {
            Ok(_) => {}
            Err(SysError::IndexOutOfBound) => break,
            Err(_) => return ERROR_WITNESS_LOAD_FAILED,
        }

        // Load the VK lazily, once, on first encountering an output to verify.
        if vk_bytes.is_none() {
            let molecule = match load_bound_vk_bytes(&args) {
                Ok(b) => b,
                Err(code) => return code,
            };
            match decode_vk_to_arkworks(&molecule) {
                Ok(b) => vk_bytes = Some(b),
                Err(e) => return vk_decode_err(e),
            }
        }
        let vk = match vk_bytes.as_deref() {
            Some(b) => b,
            None => return ERROR_VK_LOAD_FAILED,
        };

        if let Err(code) = validate_output(i, vk) {
            return code;
        }
        i += 1;
    }

    0
}

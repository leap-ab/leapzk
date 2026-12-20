#!/usr/bin/env bash
# Build the HoldProof type script for the riscv64imac CKB-VM target.
#
# Requires LLVM clang on PATH (Apple clang cannot target riscv64). On macOS:
#   brew install llvm   ->  /opt/homebrew/opt/llvm/bin
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"

TARGET="riscv64imac-unknown-none-elf"
PKG="holdproof-type"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
SCRIPT_WS="${REPO_ROOT}/script"   # the riscv (no_std) cargo workspace

if ! rustup target list --installed | grep -q "^${TARGET}$"; then
    echo "error: rust target ${TARGET} not installed (rustup target add ${TARGET})" >&2
    exit 1
fi

# Point cc-rs at LLVM clang for any transitive C compiled to riscv.
if [ -x /opt/homebrew/opt/llvm/bin/clang ]; then
    export PATH="/opt/homebrew/opt/llvm/bin:$PATH"
    export CC_riscv64imac_unknown_none_elf=clang
    export AR_riscv64imac_unknown_none_elf=llvm-ar
fi

# CKB-VM does not implement the RISC-V 'A' (atomic) extension in any version —
# execution is single-threaded. So we DISABLE native atomics (-a) and ask LLVM to
# lower any atomic (e.g. the `bytes` crate's Arc refcounts) to __sync_* libcalls
# (+forced-atomics). Those libcalls are provided as single-threaded shims in
# crates/holdproof-type/src/main.rs. Result: a binary with zero AMO opcodes that
# runs on every CKB-VM version.
CARGO_HOME_PATH="${CARGO_HOME:-$HOME/.cargo}"
RUSTUP_HOME_PATH="${RUSTUP_HOME:-$HOME/.rustup}"
export RUSTFLAGS="-C target-feature=-a,+forced-atomics --remap-path-prefix=${CARGO_HOME_PATH}/registry/src=/cargo-registry --remap-path-prefix=${RUSTUP_HOME_PATH}/toolchains=/rustup-toolchains --remap-path-prefix=${SCRIPT_WS}=/build"

cd "${SCRIPT_WS}"
cargo build --release --target "${TARGET}" -p "${PKG}"

OUT="${SCRIPT_WS}/target/${TARGET}/release/${PKG}"
echo "built: ${OUT}"

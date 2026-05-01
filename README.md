# brine-verifier

Ethereum state proof verification for Solana programs.

`brine-verifier` lets Solana programs verify Ethereum account and storage proofs (`eth_getProof`) against a trusted execution state root.

## Trust Model

The deployed program verifies Ethereum MPT account and storage proofs against the
latest execution state root stored in its verifier account. That root is updated
by a configured secp256k1 guardian multisig, so production safety depends on the
guardian set and its operations. Guardian attestations are domain-separated by
chain id, Solana program id, and verifier account to prevent signatures from one
deployment being replayed into another.

## Features

- Ethereum MPT account + storage proof verification (`no_std`)
- Keccak + RLP support for SVM-compatible verification paths
- Guardian multisig consensus updates (secp256k1)
- Deployable Solana program (`brine-program`) + TypeScript SDK (`@brine/sdk`)

## Quick Start

### Rust (library)

```rust
use brine_verifier::{verify_account_proof, verify_storage_proof};

let account = verify_account_proof(&state_root, &eth_address, &account_proof)?;
let value = verify_storage_proof(&account.storage_root, &slot, &storage_proof)?;
```

### Solana program

`brine-program` instructions:

- `0x00` `Initialize`
- `0x01` `UpdateConsensus`
- `0x02` `VerifyStorage`
- `0x03` `RotateGuardians`

Build + test:

```bash
cargo build-sbf --manifest-path brine-program/Cargo.toml
cargo test -p brine-program
```

### TypeScript SDK

```bash
npm install @brine/sdk
```

Example flow: [`sdk/examples/verify_erc20_balance.ts`](sdk/examples/verify_erc20_balance.ts)

## Workspace Layout

- `brine-keccak`: Keccak256 (syscall on-chain, software fallback on host)
- `brine-rlp`: zero-copy RLP decoder
- `brine-verifier`: core Ethereum verification and consensus policies
- `brine-program`: deployable Solana program interface
- `sdk`: TypeScript client helpers
- `test-program`: SVM CU benchmark harness

## Performance (SVM CU)

Measured using `test-program` with fresh SBF artifacts:

| Operation | CU |
| --- | ---: |
| Storage proof only (7 nodes) | 14,200 |
| Account proof only (9 nodes) | 21,738 |
| Full account + storage (9 + 7 nodes) | 35,950 |
| Storage proof x8 (stress) | 113,484 |

Run benchmark suite:

```bash
make cu-bench
```

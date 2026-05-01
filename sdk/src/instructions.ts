import {
  PublicKey,
  TransactionInstruction,
  AccountMeta,
} from "@solana/web3.js";
import { BRINE_PROGRAM_ID, MAX_GUARDIANS } from "./constants.js";
import type {
  InitializeParams,
  UpdateConsensusParams,
  VerifyStorageParams,
  RotateGuardiansParams,
} from "./types.js";


export function buildInitializeIx(
  params: InitializeParams,
  programId: PublicKey = BRINE_PROGRAM_ID
): TransactionInstruction {
  const { verifierAccount, authority, guardianAddresses, threshold } = params;

  if (guardianAddresses.length === 0 || guardianAddresses.length > MAX_GUARDIANS)
    throw new Error(`guardian count must be 1–${MAX_GUARDIANS}`);
  if (threshold < 1 || threshold > guardianAddresses.length)
    throw new Error("threshold out of range");
  for (const addr of guardianAddresses) {
    if (addr.length !== 20)
      throw new Error("each guardian address must be 20 bytes");
  }

  const data = new Uint8Array(3 + guardianAddresses.length * 20);
  data[0] = 0x00;
  data[1] = guardianAddresses.length;
  data[2] = threshold;
  let off = 3;
  for (const addr of guardianAddresses) {
    data.set(addr, off);
    off += 20;
  }

  const keys: AccountMeta[] = [
    { pubkey: verifierAccount, isSigner: false, isWritable: true },
    { pubkey: authority, isSigner: true, isWritable: false },
  ];

  return new TransactionInstruction({ programId, keys, data: Buffer.from(data) });
}


export function buildUpdateConsensusIx(
  params: UpdateConsensusParams,
  programId: PublicKey = BRINE_PROGRAM_ID
): TransactionInstruction {
  const { verifierAccount, slot, chainId, execRoot, beaconRoot, signatures, recoveryIds } = params;

  if (execRoot.length !== 32) throw new Error("execRoot must be 32 bytes");
  if (beaconRoot.length !== 32) throw new Error("beaconRoot must be 32 bytes");
  if (signatures.length !== recoveryIds.length)
    throw new Error("signatures and recoveryIds must have the same length");
  for (const sig of signatures) {
    if (sig.length !== 64)
      throw new Error("each signature must be 64 bytes (compact r||s, no recovery byte)");
  }

  const sigCount = signatures.length;
  const data = new Uint8Array(1 + 8 + 32 + 32 + 8 + 1 + sigCount * 64 + sigCount);
  let off = 0;

  data[off++] = 0x01;

  // slot as 8-byte little-endian
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  view.setBigUint64(off, slot, true);
  off += 8;

  data.set(execRoot, off);   off += 32;
  data.set(beaconRoot, off); off += 32;

  view.setBigUint64(off, chainId, true);
  off += 8;

  data[off++] = sigCount;
  for (const sig of signatures) { data.set(sig, off); off += 64; }
  for (const recid of recoveryIds) { data[off++] = recid; }

  const keys: AccountMeta[] = [
    { pubkey: verifierAccount, isSigner: false, isWritable: true },
  ];

  return new TransactionInstruction({ programId, keys, data: Buffer.from(data) });
}

export function buildVerifyStorageIx(
  params: VerifyStorageParams,
  programId: PublicKey = BRINE_PROGRAM_ID
): TransactionInstruction {
  const { verifierAccount, proofBufferAccount, ethAddress, storageSlot } = params;

  if (ethAddress.length !== 20) throw new Error("ethAddress must be 20 bytes");
  if (storageSlot.length !== 32) throw new Error("storageSlot must be 32 bytes");

  const data = new Uint8Array(1 + 20 + 32);
  data[0] = 0x02;
  data.set(ethAddress, 1);
  data.set(storageSlot, 21);

  const keys: AccountMeta[] = [
    { pubkey: verifierAccount, isSigner: false, isWritable: false },
    { pubkey: proofBufferAccount, isSigner: false, isWritable: false },
  ];

  return new TransactionInstruction({ programId, keys, data: Buffer.from(data) });
}


export function buildRotateGuardiansIx(
  params: RotateGuardiansParams,
  programId: PublicKey = BRINE_PROGRAM_ID
): TransactionInstruction {
  const { verifierAccount, authority, newGuardianAddresses, newThreshold } = params;

  if (newGuardianAddresses.length === 0 || newGuardianAddresses.length > MAX_GUARDIANS)
    throw new Error(`guardian count must be 1–${MAX_GUARDIANS}`);
  if (newThreshold < 1 || newThreshold > newGuardianAddresses.length)
    throw new Error("threshold out of range");
  for (const addr of newGuardianAddresses) {
    if (addr.length !== 20)
      throw new Error("each guardian address must be 20 bytes");
  }

  const data = new Uint8Array(3 + newGuardianAddresses.length * 20);
  data[0] = 0x03;
  data[1] = newGuardianAddresses.length;
  data[2] = newThreshold;
  let off = 3;
  for (const addr of newGuardianAddresses) {
    data.set(addr, off);
    off += 20;
  }

  const keys: AccountMeta[] = [
    { pubkey: verifierAccount, isSigner: false, isWritable: true },
    { pubkey: authority, isSigner: true, isWritable: false },
  ];

  return new TransactionInstruction({ programId, keys, data: Buffer.from(data) });
}

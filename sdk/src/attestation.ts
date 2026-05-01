import { keccak256 } from "ethereum-cryptography/keccak.js";

const DOMAIN = new TextEncoder().encode("brine-verifier:consensus:v1");

export interface AttestationContext {
  chainId: bigint;
  programId: Uint8Array;
  verifierAccount: Uint8Array;
}

/**
 * Produce the 32-byte message that guardians sign to attest a consensus update.
 *
 * Matches the on-chain `encode_consensus_attestation_v1` in consensus.rs:
 *   keccak256(domain || chain_id_BE_8 || program_id_32 || verifier_account_32
 *             || slot_BE_8 || exec_root_32 || beacon_root_32)
 *
 * IMPORTANT: slot is big-endian here (for the attestation hash), which is different
 * from the little-endian slot in the UpdateConsensus instruction wire format.
 */
export function buildAttestationMessage(
  slot: bigint,
  execRoot: Uint8Array,
  beaconRoot: Uint8Array,
  context: AttestationContext
): Uint8Array {
  if (execRoot.length !== 32) throw new Error("execRoot must be 32 bytes");
  if (beaconRoot.length !== 32) throw new Error("beaconRoot must be 32 bytes");
  if (context.programId.length !== 32) throw new Error("programId must be 32 bytes");
  if (context.verifierAccount.length !== 32) throw new Error("verifierAccount must be 32 bytes");

  const chainIdBE = new Uint8Array(8);
  new DataView(chainIdBE.buffer).setBigUint64(0, context.chainId, false);
  const slotBE = new Uint8Array(8);
  new DataView(slotBE.buffer).setBigUint64(0, slot, false); // big-endian

  const preimage = new Uint8Array(DOMAIN.length + 8 + 32 + 32 + 8 + 32 + 32);
  let off = 0;
  preimage.set(DOMAIN, off);                  off += DOMAIN.length;
  preimage.set(chainIdBE, off);               off += 8;
  preimage.set(context.programId, off);       off += 32;
  preimage.set(context.verifierAccount, off); off += 32;
  preimage.set(slotBE, off);                  off += 8;
  preimage.set(execRoot, off);                off += 32;
  preimage.set(beaconRoot, off);

  return keccak256(preimage);
}

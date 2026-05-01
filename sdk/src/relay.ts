import { buildProofBuffer } from "./proof-buffer.js";
import type { EthProofResponse, ProofBuffer } from "./types.js";

function hexToBytes(hex: string): Uint8Array {
  const h = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (h.length % 2 !== 0) throw new Error(`odd-length hex string: ${hex}`);
  const bytes = new Uint8Array(h.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

/** Left-pad hex to 32 bytes. */
function hexToBytes32(hex: string): Uint8Array {
  const raw = hexToBytes(hex);
  if (raw.length === 32) return raw;
  if (raw.length > 32) throw new Error("value exceeds 32 bytes");
  const padded = new Uint8Array(32);
  padded.set(raw, 32 - raw.length);
  return padded;
}

/** Strip 0x and convert to 20-byte address. */
function hexToAddress(hex: string): Uint8Array {
  const raw = hexToBytes(hex);
  if (raw.length !== 20) throw new Error(`expected 20-byte address, got ${raw.length}`);
  return raw;
}

/**
 * Convert an eth_getProof JSON-RPC response into a proof buffer ready to write
 * into a Solana account before calling VerifyStorage.
 *
 * Supports both formats:
 *   - Nested: response.storageProof[slotIndex]
 *   - Flat:   response.proof (as returned by some clients and the fixture file)
 */
export function proofResponseToBuffer(
  response: EthProofResponse,
  slotIndex = 0
): ProofBuffer {
  const accountNodes = response.accountProof.map(hexToBytes);

  let storageNodes: Uint8Array[];
  if (response.storageProof && response.storageProof.length > 0) {
    storageNodes = response.storageProof[slotIndex].proof.map(hexToBytes);
  } else if (response.proof) {
    storageNodes = response.proof.map(hexToBytes);
  } else {
    throw new Error("no storage proof found in response");
  }

  return buildProofBuffer(accountNodes, storageNodes);
}

/**
 * Extract the 20-byte Ethereum address from a proof response.
 */
export function addressFromProofResponse(response: EthProofResponse): Uint8Array {
  return hexToAddress(response.address);
}

/**
 * Extract the 32-byte storage slot key from a proof response.
 */
export function slotFromProofResponse(
  response: EthProofResponse,
  slotIndex = 0
): Uint8Array {
  if (response.storageProof && response.storageProof.length > 0) {
    return hexToBytes32(response.storageProof[slotIndex].key);
  }
  if (response.slot) {
    return hexToBytes32(response.slot);
  }
  throw new Error("no storage slot found in response");
}

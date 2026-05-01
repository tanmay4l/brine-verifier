import type { PublicKey } from "@solana/web3.js";

export type EthAddress = Uint8Array; // 20 bytes
export type Bytes32 = Uint8Array;    // 32 bytes

export interface InitializeParams {
  verifierAccount: PublicKey;
  authority: PublicKey;
  guardianAddresses: EthAddress[];
  threshold: number;
}

export interface UpdateConsensusParams {
  verifierAccount: PublicKey;
  slot: bigint;
  chainId: bigint;
  execRoot: Bytes32;
  beaconRoot: Bytes32;
  /** Compact 64-byte secp256k1 signatures: [r: 32][s: 32] — no recovery byte */
  signatures: Uint8Array[];
  /** Recovery IDs (0 or 1) parallel to signatures */
  recoveryIds: number[];
}

export interface VerifyStorageParams {
  verifierAccount: PublicKey;
  proofBufferAccount: PublicKey;
  ethAddress: EthAddress;
  storageSlot: Bytes32;
}

export interface RotateGuardiansParams {
  verifierAccount: PublicKey;
  authority: PublicKey;
  newGuardianAddresses: EthAddress[];
  newThreshold: number;
}

export interface ProofBuffer {
  data: Uint8Array;
  accountNodeCount: number;
  storageNodeCount: number;
}

/** Minimal subset of an eth_getProof JSON-RPC response. */
export interface EthProofResponse {
  address: string;
  accountProof: string[];
  /** Flat storage proof fields (as returned by the fixture and most clients). */
  slot?: string;
  proof?: string[];
  /** Nested storageProof array (eth_getProof standard). */
  storageProof?: Array<{
    key: string;
    value: string;
    proof: string[];
  }>;
}

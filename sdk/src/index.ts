export { VERIFIER_ACCOUNT_LEN, MAX_GUARDIANS, BRINE_PROGRAM_ID } from "./constants.js";

export type {
  EthAddress,
  Bytes32,
  InitializeParams,
  UpdateConsensusParams,
  VerifyStorageParams,
  RotateGuardiansParams,
  ProofBuffer,
  EthProofResponse,
} from "./types.js";

export {
  buildInitializeIx,
  buildUpdateConsensusIx,
  buildVerifyStorageIx,
  buildRotateGuardiansIx,
} from "./instructions.js";

export {
  buildProofBuffer,
  parseProofBuffer,
  MAX_PROOF_BUFFER_LEN,
  MAX_PROOF_NODE_LEN,
  MAX_PROOF_NODES_PER_LAYER,
} from "./proof-buffer.js";

export {
  proofResponseToBuffer,
  addressFromProofResponse,
  slotFromProofResponse,
} from "./relay.js";

export { buildAttestationMessage } from "./attestation.js";

import { PublicKey } from "@solana/web3.js";

export const VERIFIER_ACCOUNT_LEN = 500;
export const MAX_GUARDIANS = 19;

// Placeholder — replace with your deployed program address.
// Using a zero-key default so imports don't throw; override at call time.
export const BRINE_PROGRAM_ID = new PublicKey(new Uint8Array(32));

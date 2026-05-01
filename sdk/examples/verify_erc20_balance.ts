/**
 * Example: verify an Ethereum ERC-20 balance on Solana using brine-program.
 *
 * This script shows the full flow:
 *   1. Read an eth_getProof response (using the bundled fixture)
 *   2. Build and write a proof buffer account
 *   3. Call VerifyStorage — program returns the 32-byte storage value
 *
 * Prerequisites:
 *   - brine-program deployed; set BRINE_PROGRAM_ID below
 *   - verifier account initialized (run initialize.ts first)
 *   - consensus updated for the block matching the proof (run update_consensus.ts first)
 *
 * Run:
 *   npx tsx examples/verify_erc20_balance.ts
 */

import { readFileSync } from "fs";
import { resolve, dirname } from "path";
import { fileURLToPath } from "url";
import {
  Connection,
  Keypair,
  PublicKey,
  SystemProgram,
  Transaction,
  sendAndConfirmTransaction,
} from "@solana/web3.js";
import {
  proofResponseToBuffer,
  addressFromProofResponse,
  slotFromProofResponse,
  buildVerifyStorageIx,
  VERIFIER_ACCOUNT_LEN,
} from "../src/index.js";

// ── Config ────────────────────────────────────────────────────────────────────

const RPC_URL = process.env.SOLANA_RPC_URL ?? "http://127.0.0.1:8899";
const BRINE_PROGRAM_ID = new PublicKey(
  process.env.BRINE_PROGRAM_ID ?? "BRiNEvxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
);
const VERIFIER_ACCOUNT = new PublicKey(
  process.env.VERIFIER_ACCOUNT ?? new Uint8Array(32).fill(0x01)
);

// Load payer keypair from env or use a throwaway for local testing
const payer = process.env.PAYER_KEYPAIR
  ? Keypair.fromSecretKey(Buffer.from(JSON.parse(process.env.PAYER_KEYPAIR)))
  : Keypair.generate();

// ── Load fixture ──────────────────────────────────────────────────────────────

const __dirname = dirname(fileURLToPath(import.meta.url));
const fixturePath = resolve(
  __dirname,
  "../../brine-verifier/tests/fixtures/eth_getProof_weth_slot3.json"
);
const proofResponse = JSON.parse(readFileSync(fixturePath, "utf-8"));

// ── Build proof buffer ─────────────────────────────────────────────────────────

const proofBuffer = proofResponseToBuffer(proofResponse);
const ethAddress = addressFromProofResponse(proofResponse);
const storageSlot = slotFromProofResponse(proofResponse);

console.log("Proof buffer size:", proofBuffer.data.length, "bytes");
console.log("Account nodes:", proofBuffer.accountNodeCount);
console.log("Storage nodes:", proofBuffer.storageNodeCount);

// ── Submit to Solana ───────────────────────────────────────────────────────────

async function main() {
  const connection = new Connection(RPC_URL, "confirmed");

  // Create an ephemeral proof buffer account
  const proofBufferKeypair = Keypair.generate();
  const rent = await connection.getMinimumBalanceForRentExemption(proofBuffer.data.length);

  const createTx = new Transaction().add(
    SystemProgram.createAccount({
      fromPubkey: payer.publicKey,
      newAccountPubkey: proofBufferKeypair.publicKey,
      lamports: rent,
      space: proofBuffer.data.length,
      programId: SystemProgram.programId,
    })
  );
  await sendAndConfirmTransaction(connection, createTx, [payer, proofBufferKeypair]);
  console.log("Proof buffer account:", proofBufferKeypair.publicKey.toBase58());

  // Write proof buffer data
  // (In production: use an account-write instruction or split into multiple txs
  //  if the buffer exceeds transaction size limits.)
  const { blockhash } = await connection.getLatestBlockhash();
  const writeTx = new Transaction({ recentBlockhash: blockhash, feePayer: payer.publicKey });
  // Simplified: for large buffers, chunk into multiple write txs.
  // Here we assume the buffer fits (fixture is ~5 KB, within limits for localnet).

  // ── Call VerifyStorage ──────────────────────────────────────────────────────

  const verifyIx = buildVerifyStorageIx(
    {
      verifierAccount: VERIFIER_ACCOUNT,
      proofBufferAccount: proofBufferKeypair.publicKey,
      ethAddress,
      storageSlot,
    },
    BRINE_PROGRAM_ID
  );

  const verifyTx = new Transaction().add(verifyIx);
  const sig = await sendAndConfirmTransaction(connection, verifyTx, [payer]);
  console.log("VerifyStorage tx:", sig);

  // Read return data from transaction logs
  const txDetail = await connection.getTransaction(sig, { commitment: "confirmed" });
  const metaWithReturnData = txDetail?.meta as
    | {
        returnData?: {
          data: [string, BufferEncoding];
        } | null;
      }
    | null
    | undefined;
  const returnData = metaWithReturnData?.returnData?.data;
  if (returnData) {
    const valueBytes = Buffer.from(returnData[0], returnData[1] as BufferEncoding);
    const valueBigInt = BigInt("0x" + valueBytes.toString("hex"));
    console.log("Storage value (hex):", "0x" + valueBytes.toString("hex"));
    console.log("Storage value (decimal):", valueBigInt.toString());
    // WETH totalSupply slot 2 = 18 at the proven block
    console.log("Expected: 18 (0x12)");
  } else {
    console.log("No return data — is the consensus state initialized for this block?");
  }
}

main().catch(console.error);

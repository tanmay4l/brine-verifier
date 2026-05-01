import { describe, it, expect } from "vitest";
import { PublicKey } from "@solana/web3.js";
import {
  buildInitializeIx,
  buildUpdateConsensusIx,
  buildVerifyStorageIx,
  buildRotateGuardiansIx,
} from "../src/instructions.js";

const PROG = new PublicKey(new Uint8Array(32).fill(0xBB));
const VERIFIER = new PublicKey(new Uint8Array(32).fill(0x01));
const AUTHORITY = new PublicKey(new Uint8Array(32).fill(0x0A));
const PROOF_BUF = new PublicKey(new Uint8Array(32).fill(0x02));

const GUARDIAN: Uint8Array = new Uint8Array(20).fill(0xAA);
const EXEC_ROOT = new Uint8Array(32).fill(0x11);
const BEACON_ROOT = new Uint8Array(32).fill(0x22);
const ETH_ADDR = new Uint8Array(20).fill(0xC0);
const STORAGE_SLOT = new Uint8Array(32).fill(0x00);

describe("buildInitializeIx", () => {
  it("opcode is 0x00", () => {
    const ix = buildInitializeIx({ verifierAccount: VERIFIER, authority: AUTHORITY, guardianAddresses: [GUARDIAN], threshold: 1 }, PROG);
    expect(ix.data[0]).toBe(0x00);
  });

  it("encodes guardian count and threshold", () => {
    const ix = buildInitializeIx({ verifierAccount: VERIFIER, authority: AUTHORITY, guardianAddresses: [GUARDIAN, GUARDIAN], threshold: 2 }, PROG);
    expect(ix.data[1]).toBe(2);
    expect(ix.data[2]).toBe(2);
  });

  it("encodes guardian addresses", () => {
    const ix = buildInitializeIx({ verifierAccount: VERIFIER, authority: AUTHORITY, guardianAddresses: [GUARDIAN], threshold: 1 }, PROG);
    expect(new Uint8Array(ix.data.slice(3, 23))).toEqual(GUARDIAN);
  });

  it("rejects zero guardians", () => {
    expect(() => buildInitializeIx({ verifierAccount: VERIFIER, authority: AUTHORITY, guardianAddresses: [], threshold: 1 }, PROG)).toThrow();
  });

  it("rejects threshold > guardian count", () => {
    expect(() => buildInitializeIx({ verifierAccount: VERIFIER, authority: AUTHORITY, guardianAddresses: [GUARDIAN], threshold: 2 }, PROG)).toThrow();
  });

  it("authority is a signer", () => {
    const ix = buildInitializeIx({ verifierAccount: VERIFIER, authority: AUTHORITY, guardianAddresses: [GUARDIAN], threshold: 1 }, PROG);
    const authMeta = ix.keys.find(k => k.pubkey.equals(AUTHORITY));
    expect(authMeta?.isSigner).toBe(true);
  });
});

describe("buildUpdateConsensusIx", () => {
  const sig = new Uint8Array(64).fill(0x01);
  const base = { verifierAccount: VERIFIER, slot: 1000n, chainId: 1n, execRoot: EXEC_ROOT, beaconRoot: BEACON_ROOT, signatures: [sig], recoveryIds: [0] };

  it("opcode is 0x01", () => {
    expect(buildUpdateConsensusIx(base, PROG).data[0]).toBe(0x01);
  });

  it("slot is little-endian", () => {
    const ix = buildUpdateConsensusIx(base, PROG);
    const view = new DataView(ix.data.buffer, ix.data.byteOffset + 1, 8);
    expect(view.getBigUint64(0, true)).toBe(1000n);
  });

  it("chain id is little-endian after roots", () => {
    const ix = buildUpdateConsensusIx({ ...base, chainId: 8453n }, PROG);
    const view = new DataView(ix.data.buffer, ix.data.byteOffset + 1 + 8 + 32 + 32, 8);
    expect(view.getBigUint64(0, true)).toBe(8453n);
  });

  it("rejects mismatched sig/recid arrays", () => {
    expect(() => buildUpdateConsensusIx({ ...base, recoveryIds: [0, 1] }, PROG)).toThrow();
  });

  it("rejects wrong-length signature", () => {
    expect(() => buildUpdateConsensusIx({ ...base, signatures: [new Uint8Array(65)] }, PROG)).toThrow();
  });
});

describe("buildVerifyStorageIx", () => {
  const base = { verifierAccount: VERIFIER, proofBufferAccount: PROOF_BUF, ethAddress: ETH_ADDR, storageSlot: STORAGE_SLOT };

  it("opcode is 0x02", () => {
    expect(buildVerifyStorageIx(base, PROG).data[0]).toBe(0x02);
  });

  it("encodes address then slot", () => {
    const ix = buildVerifyStorageIx(base, PROG);
    expect(new Uint8Array(ix.data.slice(1, 21))).toEqual(ETH_ADDR);
    expect(new Uint8Array(ix.data.slice(21, 53))).toEqual(STORAGE_SLOT);
  });

  it("rejects wrong-length address", () => {
    expect(() => buildVerifyStorageIx({ ...base, ethAddress: new Uint8Array(19) }, PROG)).toThrow();
  });
});

describe("buildRotateGuardiansIx", () => {
  const base = { verifierAccount: VERIFIER, authority: AUTHORITY, newGuardianAddresses: [GUARDIAN], newThreshold: 1 };

  it("opcode is 0x03", () => {
    expect(buildRotateGuardiansIx(base, PROG).data[0]).toBe(0x03);
  });

  it("authority is a signer", () => {
    const ix = buildRotateGuardiansIx(base, PROG);
    const authMeta = ix.keys.find(k => k.pubkey.equals(AUTHORITY));
    expect(authMeta?.isSigner).toBe(true);
  });
});

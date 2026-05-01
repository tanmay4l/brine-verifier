import { describe, it, expect } from "vitest";
import { buildAttestationMessage } from "../src/attestation.js";

const PROGRAM_ID = new Uint8Array(32).fill(0xBB);
const VERIFIER_ACCOUNT = new Uint8Array(32).fill(0x01);
const CONTEXT = { chainId: 1n, programId: PROGRAM_ID, verifierAccount: VERIFIER_ACCOUNT };

describe("buildAttestationMessage", () => {
  it("produces 32 bytes", () => {
    const msg = buildAttestationMessage(500n, new Uint8Array(32).fill(0x11), new Uint8Array(32).fill(0x22), CONTEXT);
    expect(msg).toHaveLength(32);
  });

  it("known vector matches Rust encode_consensus_attestation_v1", () => {
    // Rust test `attestation_known_vector_matches_typescript_sdk` in brine-verifier/tests/our_checks.rs
    // independently computes this hash and asserts the same value.
    const msg = buildAttestationMessage(500n, new Uint8Array(32).fill(0x11), new Uint8Array(32).fill(0x22), CONTEXT);
    expect(Buffer.from(msg).toString("hex")).toBe(
      "de79a618f13c3bf5eb8efd43ec0cf7460f94dd425dfed51538dc88cfb5e15513"
    );
  });

  it("changes with slot", () => {
    const base = new Uint8Array(32).fill(1);
    const a = buildAttestationMessage(100n, base, base, CONTEXT);
    const b = buildAttestationMessage(200n, base, base, CONTEXT);
    expect(a).not.toEqual(b);
  });

  it("changes with exec_root", () => {
    const a = buildAttestationMessage(1n, new Uint8Array(32).fill(0xAA), new Uint8Array(32).fill(1), CONTEXT);
    const b = buildAttestationMessage(1n, new Uint8Array(32).fill(0xBB), new Uint8Array(32).fill(1), CONTEXT);
    expect(a).not.toEqual(b);
  });

  it("changes with beacon_root", () => {
    const a = buildAttestationMessage(1n, new Uint8Array(32).fill(1), new Uint8Array(32).fill(0xAA), CONTEXT);
    const b = buildAttestationMessage(1n, new Uint8Array(32).fill(1), new Uint8Array(32).fill(0xBB), CONTEXT);
    expect(a).not.toEqual(b);
  });

  it("changes with verifier context", () => {
    const base = new Uint8Array(32).fill(1);
    const a = buildAttestationMessage(1n, base, base, CONTEXT);
    const b = buildAttestationMessage(1n, base, base, {
      ...CONTEXT,
      verifierAccount: new Uint8Array(32).fill(0x02),
    });
    expect(a).not.toEqual(b);
  });

  it("rejects wrong-length exec_root", () => {
    expect(() => buildAttestationMessage(1n, new Uint8Array(16), new Uint8Array(32), CONTEXT)).toThrow();
  });
});

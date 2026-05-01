import { describe, it, expect } from "vitest";
import { buildAttestationMessage } from "../src/attestation.js";

describe("buildAttestationMessage", () => {
  it("produces 32 bytes", () => {
    const msg = buildAttestationMessage(500n, new Uint8Array(32).fill(0x11), new Uint8Array(32).fill(0x22));
    expect(msg).toHaveLength(32);
  });

  it("known vector matches Rust encode_consensus_attestation_v1", () => {
    // Rust test `attestation_known_vector_matches_typescript_sdk` in brine-verifier/tests/our_checks.rs
    // independently computes this hash and asserts the same value.
    const msg = buildAttestationMessage(500n, new Uint8Array(32).fill(0x11), new Uint8Array(32).fill(0x22));
    expect(Buffer.from(msg).toString("hex")).toBe(
      "e404a08230855f6eb498d01a601f41138849dd2f7ac398a0b429c2e89ceacd38"
    );
  });

  it("changes with slot", () => {
    const base = new Uint8Array(32).fill(1);
    const a = buildAttestationMessage(100n, base, base);
    const b = buildAttestationMessage(200n, base, base);
    expect(a).not.toEqual(b);
  });

  it("changes with exec_root", () => {
    const a = buildAttestationMessage(1n, new Uint8Array(32).fill(0xAA), new Uint8Array(32).fill(1));
    const b = buildAttestationMessage(1n, new Uint8Array(32).fill(0xBB), new Uint8Array(32).fill(1));
    expect(a).not.toEqual(b);
  });

  it("changes with beacon_root", () => {
    const a = buildAttestationMessage(1n, new Uint8Array(32).fill(1), new Uint8Array(32).fill(0xAA));
    const b = buildAttestationMessage(1n, new Uint8Array(32).fill(1), new Uint8Array(32).fill(0xBB));
    expect(a).not.toEqual(b);
  });

  it("rejects wrong-length exec_root", () => {
    expect(() => buildAttestationMessage(1n, new Uint8Array(16), new Uint8Array(32))).toThrow();
  });
});

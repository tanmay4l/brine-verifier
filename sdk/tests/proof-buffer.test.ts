import { describe, it, expect } from "vitest";
import { buildProofBuffer, parseProofBuffer } from "../src/proof-buffer.js";

describe("buildProofBuffer / parseProofBuffer", () => {
  it("round-trips empty proof", () => {
    const buf = buildProofBuffer([], []);
    expect(buf.data).toHaveLength(4);
    expect(buf.accountNodeCount).toBe(0);
    expect(buf.storageNodeCount).toBe(0);
    const parsed = parseProofBuffer(buf.data);
    expect(parsed.accountNodes).toHaveLength(0);
    expect(parsed.storageNodes).toHaveLength(0);
  });

  it("round-trips multiple nodes", () => {
    const acct = [new Uint8Array([1, 2, 3]), new Uint8Array([4, 5])];
    const stor = [new Uint8Array([0xAA, 0xBB, 0xCC, 0xDD])];
    const buf = buildProofBuffer(acct, stor);

    expect(buf.accountNodeCount).toBe(2);
    expect(buf.storageNodeCount).toBe(1);

    const parsed = parseProofBuffer(buf.data);
    expect(parsed.accountNodes[0]).toEqual(acct[0]);
    expect(parsed.accountNodes[1]).toEqual(acct[1]);
    expect(parsed.storageNodes[0]).toEqual(stor[0]);
  });

  it("header encodes counts as little-endian u16", () => {
    const buf = buildProofBuffer([new Uint8Array(1)], [new Uint8Array(1), new Uint8Array(1)]);
    // bytes 0-1: acct count = 1 (LE)
    expect(buf.data[0]).toBe(1);
    expect(buf.data[1]).toBe(0);
    // bytes 2-3: stor count = 2 (LE)
    expect(buf.data[2]).toBe(2);
    expect(buf.data[3]).toBe(0);
  });

  it("throws on truncated buffer", () => {
    expect(() => parseProofBuffer(new Uint8Array(3))).toThrow();
  });
});

import { describe, it, expect } from "vitest";
import { readFileSync } from "fs";
import { resolve, dirname } from "path";
import { fileURLToPath } from "url";
import { proofResponseToBuffer, addressFromProofResponse, slotFromProofResponse } from "../src/relay.js";
import { parseProofBuffer } from "../src/proof-buffer.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const fixture = JSON.parse(
  readFileSync(
    resolve(__dirname, "../../brine-verifier/tests/fixtures/eth_getProof_weth_slot3.json"),
    "utf-8"
  )
);

describe("proofResponseToBuffer (real fixture)", () => {
  it("parses the flat fixture format without throwing", () => {
    const buf = proofResponseToBuffer(fixture);
    expect(buf.data.length).toBeGreaterThan(4);
    expect(buf.accountNodeCount).toBe(9);
    expect(buf.storageNodeCount).toBe(7);
  });

  it("round-trips through parseProofBuffer", () => {
    const buf = proofResponseToBuffer(fixture);
    const parsed = parseProofBuffer(buf.data);
    expect(parsed.accountNodes).toHaveLength(9);
    expect(parsed.storageNodes).toHaveLength(7);
  });

  it("first account node matches fixture bytes", () => {
    const buf = proofResponseToBuffer(fixture);
    const parsed = parseProofBuffer(buf.data);
    // fixture accountProof[0] starts with 0xf90211a0...
    expect(parsed.accountNodes[0][0]).toBe(0xf9);
    expect(parsed.accountNodes[0][1]).toBe(0x02);
    expect(parsed.accountNodes[0][2]).toBe(0x11);
  });
});

describe("addressFromProofResponse", () => {
  it("returns 20 bytes for WETH address", () => {
    const addr = addressFromProofResponse(fixture);
    expect(addr).toHaveLength(20);
    // WETH: 0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2
    expect(addr[0]).toBe(0xc0);
    expect(addr[19]).toBe(0xc2);
  });
});

describe("slotFromProofResponse", () => {
  it("returns 32 bytes for slot 2", () => {
    const slot = slotFromProofResponse(fixture);
    expect(slot).toHaveLength(32);
    // slot 0x0000...0002 → last byte is 2
    expect(slot[31]).toBe(2);
    // all other bytes are 0
    expect(slot.slice(0, 31).every(b => b === 0)).toBe(true);
  });
});

import type { ProofBuffer } from "./types.js";

export function buildProofBuffer(
  accountNodes: Uint8Array[],
  storageNodes: Uint8Array[]
): ProofBuffer {
  const totalSize =
    4 +
    accountNodes.reduce((s, n) => s + 2 + n.length, 0) +
    storageNodes.reduce((s, n) => s + 2 + n.length, 0);

  const data = new Uint8Array(totalSize);
  const view = new DataView(data.buffer);

  view.setUint16(0, accountNodes.length, true);
  view.setUint16(2, storageNodes.length, true);
  let off = 4;

  for (const node of [...accountNodes, ...storageNodes]) {
    view.setUint16(off, node.length, true);
    off += 2;
    data.set(node, off);
    off += node.length;
  }

  return { data, accountNodeCount: accountNodes.length, storageNodeCount: storageNodes.length };
}

/**
 * Parse a proof buffer back into node arrays (useful for debugging).
 */
export function parseProofBuffer(data: Uint8Array): {
  accountNodes: Uint8Array[];
  storageNodes: Uint8Array[];
} {
  if (data.length < 4) throw new Error("proof buffer too short");
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);

  const acctCount = view.getUint16(0, true);
  const storCount = view.getUint16(2, true);
  let off = 4;

  const readNodes = (count: number): Uint8Array[] => {
    const nodes: Uint8Array[] = [];
    for (let i = 0; i < count; i++) {
      if (off + 2 > data.length) throw new Error("proof buffer truncated at node length");
      const len = view.getUint16(off, true);
      off += 2;
      if (off + len > data.length) throw new Error("proof buffer truncated at node data");
      nodes.push(data.slice(off, off + len));
      off += len;
    }
    return nodes;
  };

  return {
    accountNodes: readNodes(acctCount),
    storageNodes: readNodes(storCount),
  };
}

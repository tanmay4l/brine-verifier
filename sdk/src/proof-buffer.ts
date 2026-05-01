import type { ProofBuffer } from "./types.js";

export const MAX_PROOF_NODES_PER_LAYER = 65;
export const MAX_PROOF_NODE_LEN = 8 * 1024;
export const MAX_PROOF_BUFFER_LEN = 64 * 1024;

export function buildProofBuffer(
  accountNodes: Uint8Array[],
  storageNodes: Uint8Array[]
): ProofBuffer {
  validateNodeList("accountNodes", accountNodes);
  validateNodeList("storageNodes", storageNodes);

  const totalSize =
    4 +
    accountNodes.reduce((s, n) => s + 2 + n.length, 0) +
    storageNodes.reduce((s, n) => s + 2 + n.length, 0);
  if (totalSize > MAX_PROOF_BUFFER_LEN) {
    throw new Error(`proof buffer exceeds ${MAX_PROOF_BUFFER_LEN} bytes`);
  }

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
  if (data.length > MAX_PROOF_BUFFER_LEN) throw new Error("proof buffer too large");
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);

  const acctCount = view.getUint16(0, true);
  const storCount = view.getUint16(2, true);
  if (acctCount > MAX_PROOF_NODES_PER_LAYER) throw new Error("too many account proof nodes");
  if (storCount > MAX_PROOF_NODES_PER_LAYER) throw new Error("too many storage proof nodes");
  let off = 4;

  const readNodes = (count: number): Uint8Array[] => {
    const nodes: Uint8Array[] = [];
    for (let i = 0; i < count; i++) {
      if (off + 2 > data.length) throw new Error("proof buffer truncated at node length");
      const len = view.getUint16(off, true);
      off += 2;
      if (len === 0) throw new Error("proof buffer contains empty node");
      if (len > MAX_PROOF_NODE_LEN) throw new Error("proof buffer node too large");
      if (off + len > data.length) throw new Error("proof buffer truncated at node data");
      nodes.push(data.slice(off, off + len));
      off += len;
    }
    return nodes;
  };

  const accountNodes = readNodes(acctCount);
  const storageNodes = readNodes(storCount);
  if (off !== data.length) throw new Error("proof buffer has trailing bytes");

  return {
    accountNodes,
    storageNodes,
  };
}

function validateNodeList(name: string, nodes: Uint8Array[]): void {
  if (nodes.length > MAX_PROOF_NODES_PER_LAYER) {
    throw new Error(`${name} exceeds ${MAX_PROOF_NODES_PER_LAYER} nodes`);
  }
  for (const node of nodes) {
    if (node.length === 0) throw new Error(`${name} contains an empty node`);
    if (node.length > MAX_PROOF_NODE_LEN) {
      throw new Error(`${name} contains a node over ${MAX_PROOF_NODE_LEN} bytes`);
    }
  }
}

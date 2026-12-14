import { ZeroHash, getBytes, hexlify } from "ethers";
import {
  computeKeyHash,
  encryptChunk,
  encryptNode,
  generateSessionKeyHex,
  normalizeKeyHex,
} from "./cipher.js";
import {
  assertBytes32Hex,
  buildPositionalMerkleTree,
  buildSha256MerkleTree,
  buildSha256MerkleTreeFromChunks,
  computeTreeDimensions,
  isPowerOfTwo,
  keccak256Hex,
} from "./merkle.js";
import type {
  CiphertextBundle,
  HexString,
  PreparedDealBundle,
  TamperMode,
  TamperOptions,
  TamperedDealBundle,
} from "./types.js";

function encryptBundleParts(
  chunks: readonly Uint8Array[],
  treeNodes: readonly HexString[],
  fileSize: number,
  numChunks: number,
  treeDepth: number,
  keyHex: HexString
): {
  bundle: CiphertextBundle;
  chunksCipherRoot: HexString;
  treeCipherRoot: HexString;
  keyHash: HexString;
} {
  const encryptedChunks: HexString[] = new Array(numChunks);
  const chunkLeafHashes: HexString[] = new Array(numChunks);

  for (let i = 0; i < numChunks; i++) {
    const cipherBytes = encryptChunk(keyHex, i, chunks[i]);
    encryptedChunks[i] = hexlify(cipherBytes).toLowerCase() as HexString;
    chunkLeafHashes[i] = keccak256Hex(cipherBytes);
  }

  const encryptedTree: HexString[] = new Array(2 * numChunks);
  encryptedTree[0] = ZeroHash.toLowerCase() as HexString;
  for (let j = 1; j < 2 * numChunks; j++) {
    encryptedTree[j] = encryptNode(keyHex, j, treeNodes[j]);
  }

  const chunksTree = buildPositionalMerkleTree(chunkLeafHashes);
  const nodeTree = buildPositionalMerkleTree(encryptedTree);

  return {
    bundle: {
      version: 1,
      fileSize,
      numChunks,
      treeDepth,
      encryptedChunks,
      encryptedTree,
    },
    chunksCipherRoot: chunksTree.root,
    treeCipherRoot: nodeTree.root,
    keyHash: computeKeyHash(keyHex),
  };
}

function createMutatedAlternativeFile(original: Uint8Array): Uint8Array {
  const alt = new Uint8Array(original);
  alt[0] ^= 0xff;
  if (alt.length > 1) {
    alt[alt.length - 1] ^= 0x5a;
  }
  return alt;
}

/**
 * Alice chuẩn bị toàn bộ dữ liệu giao dịch:
 * tính cây SHA-256 Merkle (V(m)), mã hóa chunks & tree nodes bằng khóa phiên k,
 * và tính chunksCipherRoot, treeCipherRoot, keyHash để cam kết on-chain.
 */
export function prepareDealBundle(
  fileBytes: Uint8Array,
  customKey?: Uint8Array | HexString
): PreparedDealBundle {
  const keyHex =
    customKey !== undefined ? normalizeKeyHex(customKey) : generateSessionKeyHex();
  const sessionKey = getBytes(keyHex);
  const tree = buildSha256MerkleTree(fileBytes);
  const encrypted = encryptBundleParts(
    tree.chunks,
    tree.nodes,
    tree.fileSize,
    tree.numChunks,
    tree.treeDepth,
    keyHex
  );

  return {
    bundle: encrypted.bundle,
    expectedFileRoot: tree.root,
    fileSize: tree.fileSize,
    numChunks: tree.numChunks,
    treeDepth: tree.treeDepth,
    sessionKey,
    sessionKeyHex: keyHex,
    keyHash: encrypted.keyHash,
    chunksCipherRoot: encrypted.chunksCipherRoot,
    treeCipherRoot: encrypted.treeCipherRoot,
  };
}

/** Đóng gói CiphertextBundle sang chuỗi JSON gọn để upload qua HTTP Relay Server. */
export function serializeBundle(bundle: CiphertextBundle): string {
  return JSON.stringify(bundle);
}

/** Phân tích và kiểm tra cấu trúc CiphertextBundle từ chuỗi JSON. */
export function deserializeBundle(json: string): CiphertextBundle {
  const parsed: unknown = JSON.parse(json);
  if (!parsed || typeof parsed !== "object") {
    throw new Error("Invalid CiphertextBundle JSON object");
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.version !== 1) {
    throw new Error("Unsupported CiphertextBundle version");
  }
  if (
    typeof obj.fileSize !== "number" ||
    !Number.isSafeInteger(obj.fileSize) ||
    obj.fileSize <= 0
  ) {
    throw new Error("Invalid CiphertextBundle fileSize");
  }
  if (
    typeof obj.numChunks !== "number" ||
    !isPowerOfTwo(obj.numChunks) ||
    typeof obj.treeDepth !== "number"
  ) {
    throw new Error("Invalid CiphertextBundle dimensions");
  }
  const expectedDims = computeTreeDimensions(obj.fileSize);
  if (
    obj.numChunks !== expectedDims.numChunks ||
    obj.treeDepth !== expectedDims.treeDepth
  ) {
    throw new Error("CiphertextBundle dimensions do not match fileSize");
  }
  if (
    !Array.isArray(obj.encryptedChunks) ||
    obj.encryptedChunks.length !== obj.numChunks
  ) {
    throw new Error("Invalid CiphertextBundle encryptedChunks length");
  }
  if (
    !Array.isArray(obj.encryptedTree) ||
    obj.encryptedTree.length !== 2 * obj.numChunks
  ) {
    throw new Error("Invalid CiphertextBundle encryptedTree length");
  }
  if (
    typeof obj.encryptedTree[0] !== "string" ||
    obj.encryptedTree[0].toLowerCase() !== ZeroHash.toLowerCase()
  ) {
    throw new Error("CiphertextBundle encryptedTree[0] must be ZeroHash");
  }

  return {
    version: 1,
    fileSize: obj.fileSize,
    numChunks: obj.numChunks,
    treeDepth: obj.treeDepth,
    encryptedChunks: obj.encryptedChunks as HexString[],
    encryptedTree: obj.encryptedTree.map((node, idx) =>
      assertBytes32Hex(String(node), `encryptedTree[${idx}]`)
    ),
  };
}

/**
 * Tạo bản mã gian lận cho Cheat Simulator & Kiểm thử bảo mật:
 * - "BAD_LEAF": sửa 1 byte (hoặc sai độ dài) ở chunk trước khi mã hóa nhưng giữ cây SHA-256 gốc.
 * - "BAD_INTERNAL": tạo tệp giả có cây con nhất quán nhưng giữ nguyên nút cha để qua mặt disputeRoot/disputeLeaf.
 * - "BAD_ROOT": mã hóa tệp khác hoàn toàn (lệch ở gốc so với expectedFileRoot).
 */
export function tamperBundleForSimulation(
  bundle: CiphertextBundle | null,
  fileBytes: Uint8Array,
  key: Uint8Array | HexString,
  mode: TamperMode,
  options: TamperOptions = {}
): TamperedDealBundle {
  if (bundle && bundle.fileSize !== fileBytes.length) {
    throw new Error("Provided bundle fileSize does not match fileBytes.length");
  }

  const keyHex = normalizeKeyHex(key);
  const sessionKey = getBytes(keyHex);
  const honest = buildSha256MerkleTree(fileBytes);
  const { fileSize, numChunks, treeDepth, root: honestRoot } = honest;

  let tamperedChunks: Uint8Array[] = honest.chunks.map((c) => new Uint8Array(c));
  let tamperedNodes: HexString[] = honest.nodes.slice();

  if (mode === "BAD_LEAF") {
    const defaultIdx =
      numChunks > 3 && honest.chunks[3].length > 0 ? 3 : 0;
    const targetIdx = options.chunkIndex ?? defaultIdx;
    if (
      !Number.isSafeInteger(targetIdx) ||
      targetIdx < 0 ||
      targetIdx >= numChunks
    ) {
      throw new Error(`Invalid chunkIndex ${targetIdx}`);
    }

    const current = tamperedChunks[targetIdx];
    if (options.corruptLength) {
      tamperedChunks[targetIdx] =
        current.length > 1
          ? current.slice(0, current.length - 1)
          : new Uint8Array([...current, 0x42]);
    } else if (current.length > 0) {
      current[0] ^= 0xff;
    } else {
      tamperedChunks[targetIdx] = new Uint8Array([0x42]);
    }
  } else if (mode === "BAD_INTERNAL") {
    if (numChunks < 2) {
      throw new Error(
        "BAD_INTERNAL requires fileSize > 1024 bytes (numChunks >= 2)"
      );
    }
    const parentIndex = options.targetParentIndex ?? 1;
    if (
      !Number.isSafeInteger(parentIndex) ||
      parentIndex < 1 ||
      parentIndex >= numChunks
    ) {
      throw new Error(
        `targetParentIndex must be in [1, ${numChunks - 1}], got ${parentIndex}`
      );
    }

    const fakeBytes =
      options.fakeFileBytes ?? createMutatedAlternativeFile(fileBytes);
    if (fakeBytes.length !== fileSize) {
      throw new Error("fakeFileBytes must have the same length as fileBytes");
    }
    const fakeTree = buildSha256MerkleTree(fakeBytes);
    if (fakeTree.nodes[parentIndex] === honest.nodes[parentIndex]) {
      throw new Error(
        "fakeFileBytes produced identical subtree hash at targetParentIndex"
      );
    }

    // Thay toàn bộ cây con dưới parentIndex bằng cây của fakeBytes, giữ nguyên nút parentIndex và tổ tiên
    const queue = [2 * parentIndex, 2 * parentIndex + 1];
    while (queue.length > 0) {
      const nodeIdx = queue.shift()!;
      if (nodeIdx >= 2 * numChunks) {
        continue;
      }
      tamperedNodes[nodeIdx] = fakeTree.nodes[nodeIdx];
      if (nodeIdx >= numChunks) {
        const chunkIdx = nodeIdx - numChunks;
        tamperedChunks[chunkIdx] = new Uint8Array(fakeTree.chunks[chunkIdx]);
      } else {
        queue.push(2 * nodeIdx, 2 * nodeIdx + 1);
      }
    }
  } else if (mode === "BAD_ROOT") {
    const fakeBytes =
      options.fakeFileBytes ?? createMutatedAlternativeFile(fileBytes);
    if (fakeBytes.length === 0) {
      throw new Error("fakeFileBytes must be non-empty");
    }
    const fakeTree = buildSha256MerkleTree(fakeBytes);
    if (fakeTree.root === honestRoot) {
      throw new Error("fakeFileBytes produced identical root to honest file");
    }
    tamperedChunks = fakeTree.chunks.map((c) => new Uint8Array(c));
    tamperedNodes = buildSha256MerkleTreeFromChunks(tamperedChunks);
  } else {
    throw new Error(`Unsupported tamper mode: ${String(mode)}`);
  }

  const encrypted = encryptBundleParts(
    tamperedChunks,
    tamperedNodes,
    fileSize,
    numChunks,
    treeDepth,
    keyHex
  );

  return {
    bundle: encrypted.bundle,
    expectedFileRoot: honestRoot,
    fileSize,
    numChunks,
    treeDepth,
    sessionKey,
    sessionKeyHex: keyHex,
    keyHash: encrypted.keyHash,
    chunksCipherRoot: encrypted.chunksCipherRoot,
    treeCipherRoot: encrypted.treeCipherRoot,
    mode,
  };
}

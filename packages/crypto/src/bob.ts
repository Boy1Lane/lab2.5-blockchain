import { ZeroHash, getBytes, isHexString } from "ethers";
import { decryptChunk, decryptNode, normalizeKeyHex } from "./cipher.js";
import {
  assertBytes32Hex,
  buildPositionalMerkleTree,
  computeTreeDimensions,
  concatBytes,
  expectedChunkLen,
  getPositionalProof,
  isPowerOfTwo,
  keccak256Hex,
  sha256Hex,
} from "./merkle.js";
import type {
  CiphertextBundle,
  DecryptVerifyResult,
  HexString,
  InternalDisputeProof,
  LeafDisputeProof,
  PositionalMerkleTree,
  RootDisputeProof,
  VerifyBundleResult,
} from "./types.js";

function buildBundleTrees(bundle: CiphertextBundle): {
  chunksTree: PositionalMerkleTree;
  nodeTree: PositionalMerkleTree;
} {
  const chunkLeafHashes = bundle.encryptedChunks.map((cipherChunk, i) => {
    if (!isHexString(cipherChunk)) {
      throw new Error(`encryptedChunks[${i}] is not valid hex`);
    }
    return keccak256Hex(getBytes(cipherChunk));
  });
  const chunksTree = buildPositionalMerkleTree(chunkLeafHashes);
  const nodeTree = buildPositionalMerkleTree(bundle.encryptedTree);
  return { chunksTree, nodeTree };
}

/**
 * Bob chạy hàm này TRƯỚC KHI nạp tiền vào Escrow (`fundDeal`):
 * kiểm tra tính nhất quán của bản mã tải về và đối chiếu khớp với
 * `chunksCipherRoot` & `treeCipherRoot` mà Alice đã cam kết on-chain.
 */
export function verifyCipherBundle(
  bundle: CiphertextBundle,
  expectedChunksCipherRoot: HexString,
  expectedTreeCipherRoot: HexString,
  numChunks: number,
  expectedFileSize?: number
): VerifyBundleResult {
  try {
    if (!bundle || typeof bundle !== "object" || bundle.version !== 1) {
      return { valid: false, reason: "Invalid bundle version" };
    }
    if (!isPowerOfTwo(numChunks) || bundle.numChunks !== numChunks) {
      return {
        valid: false,
        reason: `numChunks mismatch: expected ${numChunks}, got ${bundle.numChunks}`,
      };
    }
    if (
      !Number.isSafeInteger(bundle.fileSize) ||
      bundle.fileSize <= 0 ||
      (expectedFileSize !== undefined && bundle.fileSize !== expectedFileSize)
    ) {
      return {
        valid: false,
        reason: "fileSize mismatch or non-positive",
      };
    }

    const dims = computeTreeDimensions(bundle.fileSize);
    if (dims.numChunks !== numChunks || bundle.treeDepth !== dims.treeDepth) {
      return {
        valid: false,
        reason: "Bundle tree dimensions do not match fileSize",
      };
    }
    if (
      !Array.isArray(bundle.encryptedChunks) ||
      bundle.encryptedChunks.length !== numChunks
    ) {
      return {
        valid: false,
        reason: "encryptedChunks array length mismatch",
      };
    }
    if (
      !Array.isArray(bundle.encryptedTree) ||
      bundle.encryptedTree.length !== 2 * numChunks
    ) {
      return {
        valid: false,
        reason: "encryptedTree array length mismatch",
      };
    }
    if (
      !isHexString(bundle.encryptedTree[0], 32) ||
      bundle.encryptedTree[0].toLowerCase() !== ZeroHash.toLowerCase()
    ) {
      return {
        valid: false,
        reason: "encryptedTree[0] must be ZeroHash",
      };
    }

    for (let i = 0; i < numChunks; i++) {
      const hex = bundle.encryptedChunks[i];
      if (!isHexString(hex)) {
        return { valid: false, reason: `encryptedChunks[${i}] is invalid hex` };
      }
      const byteLen = getBytes(hex).length;
      const expLen = expectedChunkLen(bundle.fileSize, i);
      if (byteLen !== expLen) {
        return {
          valid: false,
          reason: `encryptedChunks[${i}] length ${byteLen} != expected ${expLen}`,
        };
      }
    }

    const { chunksTree, nodeTree } = buildBundleTrees(bundle);
    const normChunksRoot = assertBytes32Hex(
      expectedChunksCipherRoot,
      "expectedChunksCipherRoot"
    );
    const normTreeRoot = assertBytes32Hex(
      expectedTreeCipherRoot,
      "expectedTreeCipherRoot"
    );

    if (chunksTree.root !== normChunksRoot) {
      return {
        valid: false,
        reason: "chunksCipherRoot does not match on-chain commitment",
      };
    }
    if (nodeTree.root !== normTreeRoot) {
      return {
        valid: false,
        reason: "treeCipherRoot does not match on-chain commitment",
      };
    }

    return {
      valid: true,
      chunksCipherRoot: chunksTree.root,
      treeCipherRoot: nodeTree.root,
    };
  } catch (err) {
    return {
      valid: false,
      reason: err instanceof Error ? err.message : "Unknown bundle verification error",
    };
  }
}

/**
 * Bob giải mã bản mã bằng khóa k vừa lộ on-chain và kiểm tra điều kiện hợp lệ V(m) == 1.
 * Nếu phát hiện gian lận, tự động xác định đúng 1 trong 3 loại lỗi (ROOT / INTERNAL / LEAF)
 * và trích xuất đầy đủ Fraud Proof O(log N) để gửi lên Smart Contract.
 */
export function decryptAndVerify(
  bundle: CiphertextBundle,
  key: Uint8Array | HexString,
  expectedFileRoot: HexString,
  fileSize: number
): DecryptVerifyResult {
  const keyHex = normalizeKeyHex(key);
  const normExpectedRoot = assertBytes32Hex(expectedFileRoot, "expectedFileRoot");
  const dims = computeTreeDimensions(fileSize);

  if (
    bundle.numChunks !== dims.numChunks ||
    bundle.treeDepth !== dims.treeDepth ||
    bundle.encryptedChunks.length !== dims.numChunks ||
    bundle.encryptedTree.length !== 2 * dims.numChunks
  ) {
    throw new Error("Bundle structure does not match expected fileSize dimensions");
  }

  const { numChunks } = dims;
  const { chunksTree, nodeTree } = buildBundleTrees(bundle);

  // Giải mã các nút cây Merkle (chỉ số 1 .. 2N - 1)
  const decodedTree: HexString[] = new Array(2 * numChunks);
  decodedTree[0] = ZeroHash.toLowerCase() as HexString;
  for (let j = 1; j < 2 * numChunks; j++) {
    decodedTree[j] = decryptNode(keyHex, j, bundle.encryptedTree[j]);
  }

  // 1. Kiểm tra nút gốc (disputeRoot)
  if (decodedTree[1] !== normExpectedRoot) {
    return {
      valid: false,
      reason: `Decrypted Merkle root ${decodedTree[1]} != expected ${normExpectedRoot}`,
      proof: {
        fraudType: "ROOT",
        rootProof: {
          cipherRootNode: bundle.encryptedTree[1],
          treeProof: getPositionalProof(nodeTree, 1),
        },
      },
    };
  }

  // 2. Kiểm tra tất cả nút trung gian (disputeInternalNode)
  for (let j = 1; j < numChunks; j++) {
    const expectedParent = sha256Hex(
      concatBytes(getBytes(decodedTree[2 * j]), getBytes(decodedTree[2 * j + 1]))
    );
    if (expectedParent !== decodedTree[j]) {
      return {
        valid: false,
        reason: `Internal node mismatch at index ${j}: SHA256(x[${2 * j}] || x[${2 * j + 1}]) != x[${j}]`,
        proof: {
          fraudType: "INTERNAL",
          internalProof: {
            parentIndex: j,
            cipherNodes: [
              bundle.encryptedTree[j],
              bundle.encryptedTree[2 * j],
              bundle.encryptedTree[2 * j + 1],
            ],
            parentProof: getPositionalProof(nodeTree, j),
            leftProof: getPositionalProof(nodeTree, 2 * j),
            rightProof: getPositionalProof(nodeTree, 2 * j + 1),
          },
        },
      };
    }
  }

  // 3. Giải mã & kiểm tra tất cả nút lá (disputeLeaf)
  const decodedChunks: Uint8Array[] = new Array(numChunks);
  for (let i = 0; i < numChunks; i++) {
    const chunk = decryptChunk(keyHex, i, bundle.encryptedChunks[i]);
    const expLen = expectedChunkLen(fileSize, i);
    if (chunk.length !== expLen || sha256Hex(chunk) !== decodedTree[numChunks + i]) {
      return {
        valid: false,
        reason:
          chunk.length !== expLen
            ? `Chunk ${i} length ${chunk.length} != expected ${expLen}`
            : `Chunk ${i} SHA-256 does not match decrypted leaf node ${numChunks + i}`,
        proof: {
          fraudType: "LEAF",
          leafProof: {
            chunkIndex: i,
            cipherChunk: bundle.encryptedChunks[i],
            cipherLeafNode: bundle.encryptedTree[numChunks + i],
            chunkProof: getPositionalProof(chunksTree, i),
            treeProof: getPositionalProof(nodeTree, numChunks + i),
          },
        },
      };
    }
    decodedChunks[i] = chunk;
  }

  // 4. Hợp lệ hoàn toàn: ghép về đúng fileSize bytes
  const fileBytes = new Uint8Array(fileSize);
  let offset = 0;
  for (let i = 0; i < numChunks; i++) {
    if (decodedChunks[i].length > 0) {
      fileBytes.set(decodedChunks[i], offset);
      offset += decodedChunks[i].length;
    }
  }

  return { valid: true, fileBytes };
}

/**
 * Tạo Fraud Proof hợp lệ về mặt Merkle cho gốc trên bundle bất kỳ (dùng test kịch bản Bob gian lận gửi disputeRoot giả).
 */
export function buildFakeRootProof(bundle: CiphertextBundle): RootDisputeProof {
  const { nodeTree } = buildBundleTrees(bundle);
  return {
    cipherRootNode: bundle.encryptedTree[1],
    treeProof: getPositionalProof(nodeTree, 1),
  };
}

/**
 * Tạo Fraud Proof hợp lệ về mặt Merkle cho nút trung gian (dùng test Bob gian lận gửi disputeInternalNode giả).
 */
export function buildFakeInternalProof(
  bundle: CiphertextBundle,
  parentIndex = 1
): InternalDisputeProof {
  if (
    !Number.isSafeInteger(parentIndex) ||
    parentIndex < 1 ||
    parentIndex >= bundle.numChunks
  ) {
    throw new Error(
      `parentIndex must be in [1, ${bundle.numChunks - 1}], got ${parentIndex}`
    );
  }
  const { nodeTree } = buildBundleTrees(bundle);
  return {
    parentIndex,
    cipherNodes: [
      bundle.encryptedTree[parentIndex],
      bundle.encryptedTree[2 * parentIndex],
      bundle.encryptedTree[2 * parentIndex + 1],
    ],
    parentProof: getPositionalProof(nodeTree, parentIndex),
    leftProof: getPositionalProof(nodeTree, 2 * parentIndex),
    rightProof: getPositionalProof(nodeTree, 2 * parentIndex + 1),
  };
}

/**
 * Tạo Fraud Proof hợp lệ về mặt Merkle cho lá (dùng test Bob gian lận gửi disputeLeaf giả).
 */
export function buildFakeLeafProof(
  bundle: CiphertextBundle,
  chunkIndex = 0
): LeafDisputeProof {
  if (
    !Number.isSafeInteger(chunkIndex) ||
    chunkIndex < 0 ||
    chunkIndex >= bundle.numChunks
  ) {
    throw new Error(
      `chunkIndex must be in [0, ${bundle.numChunks - 1}], got ${chunkIndex}`
    );
  }
  const { chunksTree, nodeTree } = buildBundleTrees(bundle);
  return {
    chunkIndex,
    cipherChunk: bundle.encryptedChunks[chunkIndex],
    cipherLeafNode: bundle.encryptedTree[bundle.numChunks + chunkIndex],
    chunkProof: getPositionalProof(chunksTree, chunkIndex),
    treeProof: getPositionalProof(nodeTree, bundle.numChunks + chunkIndex),
  };
}

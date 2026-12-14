import {
  ZeroHash,
  getBytes,
  isHexString,
  keccak256,
  sha256,
} from "ethers";
import {
  CHUNK_SIZE,
  type HexString,
  type PositionalMerkleTree,
  type Sha256MerkleTree,
  type SplitChunksResult,
  type TreeDimensions,
} from "./types.js";

/** Tính băm SHA-256 cho mảng byte và trả về chuỗi hex 32-byte chuẩn 0x. */
export function sha256Hex(data: Uint8Array): HexString {
  return sha256(data).toLowerCase() as HexString;
}

/** Tính băm Keccak-256 cho mảng byte và trả về chuỗi hex 32-byte chuẩn 0x. */
export function keccak256Hex(data: Uint8Array): HexString {
  return keccak256(data).toLowerCase() as HexString;
}

/** Nối hai mảng byte thành một mảng mới (không dùng Node Buffer để chạy được trên trình duyệt). */
export function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

/** Kiểm tra một số nguyên dương có phải là lũy thừa của 2 hay không. */
export function isPowerOfTwo(n: number): boolean {
  return Number.isSafeInteger(n) && n >= 1 && (n & (n - 1)) === 0;
}

/** Kiểm tra và chuẩn hóa chuỗi bytes32 hex về chữ thường. */
export function assertBytes32Hex(value: string, label: string): HexString {
  if (!isHexString(value, 32)) {
    throw new Error(`${label} must be a 32-byte hex string`);
  }
  return value.toLowerCase() as HexString;
}

/**
 * Tính số lượng chunk (N = 2^h) và độ sâu cây (h) cho kích thước tệp > 0.
 * Với fileSize <= 1024: numChunks = 1, treeDepth = 0.
 */
export function computeTreeDimensions(fileSize: number): TreeDimensions {
  if (!Number.isSafeInteger(fileSize) || fileSize <= 0) {
    throw new Error("fileSize must be a positive integer");
  }
  const minChunks = Math.ceil(fileSize / CHUNK_SIZE);
  let numChunks = 1;
  let treeDepth = 0;
  while (numChunks < minChunks) {
    numChunks *= 2;
    treeDepth += 1;
  }
  return { numChunks, treeDepth };
}

/**
 * Độ dài tất định của chunk thứ i theo SPEC.md (không đệm rác vào dữ liệu).
 */
export function expectedChunkLen(fileSize: number, chunkIndex: number): number {
  if (!Number.isSafeInteger(fileSize) || fileSize <= 0) {
    throw new Error("fileSize must be a positive integer");
  }
  if (!Number.isSafeInteger(chunkIndex) || chunkIndex < 0) {
    throw new Error("chunkIndex must be a non-negative integer");
  }
  const start = chunkIndex * CHUNK_SIZE;
  if (start >= fileSize) {
    return 0;
  }
  const remaining = fileSize - start;
  return remaining >= CHUNK_SIZE ? CHUNK_SIZE : remaining;
}

/**
 * Chia tệp nhị phân thành N = 2^h chunks theo CHUNK_SIZE = 1024 bytes.
 * Các chunk phụ để tròn lũy thừa 2 có độ dài đúng 0 byte.
 */
export function splitIntoChunks(fileBytes: Uint8Array): SplitChunksResult {
  if (!(fileBytes instanceof Uint8Array)) {
    throw new TypeError("fileBytes must be a Uint8Array");
  }
  const fileSize = fileBytes.length;
  const { numChunks, treeDepth } = computeTreeDimensions(fileSize);
  const chunks: Uint8Array[] = new Array(numChunks);

  for (let i = 0; i < numChunks; i++) {
    const start = i * CHUNK_SIZE;
    const len = expectedChunkLen(fileSize, i);
    chunks[i] = len === 0 ? new Uint8Array(0) : fileBytes.slice(start, start + len);
  }

  return { fileSize, numChunks, treeDepth, chunks };
}

/**
 * Xây dựng mảng cây SHA-256 Merkle 1-based kích thước 2N từ N chunks có sẵn.
 */
export function buildSha256MerkleTreeFromChunks(
  chunks: readonly Uint8Array[]
): HexString[] {
  const numChunks = chunks.length;
  if (!isPowerOfTwo(numChunks)) {
    throw new Error("chunks.length must be a power of 2");
  }

  const nodes = new Array<HexString>(2 * numChunks).fill(
    ZeroHash.toLowerCase() as HexString
  );
  for (let i = 0; i < numChunks; i++) {
    nodes[numChunks + i] = sha256Hex(chunks[i]);
  }
  for (let j = numChunks - 1; j >= 1; j--) {
    const combined = concatBytes(
      getBytes(nodes[2 * j]),
      getBytes(nodes[2 * j + 1])
    );
    nodes[j] = sha256Hex(combined);
  }
  return nodes;
}

/**
 * Xây dựng toàn bộ cây SHA-256 Merkle cho tệp m (gồm chunks, mảng nodes 2N và root = nodes[1]).
 */
export function buildSha256MerkleTree(fileBytes: Uint8Array): Sha256MerkleTree {
  const split = splitIntoChunks(fileBytes);
  const nodes = buildSha256MerkleTreeFromChunks(split.chunks);
  return {
    ...split,
    nodes,
    root: nodes[1],
  };
}

/**
 * Lõi hàm kiểm tra tính hợp lệ V(m): tính gốc SHA-256 Merkle cho tệp m.
 * Khi tệp <= 1024 bytes (N = 1, h = 0), kết quả trùng khớp 100% với SHA256(m).
 */
export function computeValidityHash(fileBytes: Uint8Array): HexString {
  return buildSha256MerkleTree(fileBytes).root;
}

/** Kiểm tra nhanh V(m) == 1 so với expectedFileRoot (d). */
export function verifyValidity(
  fileBytes: Uint8Array,
  expectedFileRoot: HexString
): boolean {
  if (!(fileBytes instanceof Uint8Array) || fileBytes.length === 0) {
    return false;
  }
  if (!isHexString(expectedFileRoot, 32)) {
    return false;
  }
  return computeValidityHash(fileBytes) === expectedFileRoot.toLowerCase();
}

/**
 * Xây dựng cây Positional Keccak-256 Merkle từ các lá bytes32 (không dùng sorted-pair).
 */
export function buildPositionalMerkleTree(
  leaves: readonly HexString[]
): PositionalMerkleTree {
  if (!isPowerOfTwo(leaves.length)) {
    throw new Error("Positional Merkle tree leaves count must be a power of 2");
  }

  const normalizedLeaves = leaves.map((leaf, idx) =>
    assertBytes32Hex(leaf, `leaf[${idx}]`)
  );

  const layers: HexString[][] = [normalizedLeaves];
  while (layers[layers.length - 1].length > 1) {
    const prev = layers[layers.length - 1];
    const next: HexString[] = new Array(prev.length / 2);
    for (let i = 0; i < prev.length; i += 2) {
      const combined = concatBytes(getBytes(prev[i]), getBytes(prev[i + 1]));
      next[i / 2] = keccak256Hex(combined);
    }
    layers.push(next);
  }

  return {
    leaves: normalizedLeaves,
    layers,
    root: layers[layers.length - 1][0],
    depth: layers.length - 1,
  };
}

/**
 * Trích xuất Positional Merkle Proof cho lá tại vị trí `index`.
 */
export function getPositionalProof(
  tree: PositionalMerkleTree | readonly (readonly HexString[])[],
  index: number
): HexString[] {
  const layers = Array.isArray(tree) ? tree : (tree as PositionalMerkleTree).layers;
  if (layers.length === 0 || layers[0].length === 0) {
    throw new Error("Empty Merkle tree");
  }
  if (
    !Number.isSafeInteger(index) ||
    index < 0 ||
    index >= layers[0].length
  ) {
    throw new Error(`index ${index} out of bounds [0, ${layers[0].length - 1}]`);
  }

  const depth = layers.length - 1;
  const proof: HexString[] = new Array(depth);
  let idx = BigInt(index);

  for (let level = 0; level < depth; level++) {
    const siblingIdx = Number((idx & 1n) === 0n ? idx + 1n : idx - 1n);
    proof[level] = layers[level][siblingIdx];
    idx >>= 1n;
  }
  return proof;
}

/**
 * Xác minh Positional Merkle Proof khớp thuật toán Solidity trong SPEC.md.
 * Bắt buộc proof.length == depth và kiểm tra idx == 0 sau vòng lặp.
 */
export function verifyPositionalProof(
  root: HexString,
  leaf: HexString,
  index: number,
  proof: readonly HexString[],
  depth: number
): boolean {
  if (
    !Number.isSafeInteger(index) ||
    index < 0 ||
    !Number.isSafeInteger(depth) ||
    depth < 0 ||
    proof.length !== depth
  ) {
    return false;
  }
  if (!isHexString(root, 32) || !isHexString(leaf, 32)) {
    return false;
  }

  let computed = leaf.toLowerCase() as HexString;
  let idx = BigInt(index);

  for (let level = 0; level < depth; level++) {
    const sibling = proof[level];
    if (!isHexString(sibling, 32)) {
      return false;
    }
    const combined =
      (idx & 1n) === 0n
        ? concatBytes(getBytes(computed), getBytes(sibling))
        : concatBytes(getBytes(sibling), getBytes(computed));
    computed = keccak256Hex(combined);
    idx >>= 1n;
  }

  return idx === 0n && computed === root.toLowerCase();
}

import { getBytes, hexlify, isHexString, keccak256, solidityPacked } from "ethers";
import { assertBytes32Hex } from "./merkle.js";
import { DOMAIN_CHUNK, DOMAIN_NODE, type HexString } from "./types.js";

/** Chuẩn hóa khóa phiên 32 bytes từ Uint8Array hoặc HexString về bytes32 hex chữ thường. */
export function normalizeKeyHex(key: Uint8Array | HexString): HexString {
  if (typeof key === "string") {
    return assertBytes32Hex(key, "sessionKey");
  }
  if (key instanceof Uint8Array) {
    if (key.length !== 32) {
      throw new Error(`sessionKey must be 32 bytes, got ${key.length}`);
    }
    return hexlify(key).toLowerCase() as HexString;
  }
  throw new TypeError("sessionKey must be a 32-byte Uint8Array or HexString");
}

/** Sinh khóa phiên ngẫu nhiên 32 bytes (256-bit) dùng Web Crypto API (tương thích Node & Browser). */
export function generateSessionKey(): Uint8Array {
  const webCrypto = globalThis.crypto;
  if (!webCrypto || typeof webCrypto.getRandomValues !== "function") {
    throw new Error("globalThis.crypto.getRandomValues is not available");
  }
  const key = new Uint8Array(32);
  webCrypto.getRandomValues(key);
  return key;
}

/** Sinh khóa phiên ngẫu nhiên 32 bytes trả về dạng HexString. */
export function generateSessionKeyHex(): HexString {
  return hexlify(generateSessionKey()).toLowerCase() as HexString;
}

/** Tính keyHash = keccak256(abi.encodePacked(k)) khớp với Solidity. */
export function computeKeyHash(key: Uint8Array | HexString): HexString {
  const keyHex = normalizeKeyHex(key);
  return keccak256(keyHex).toLowerCase() as HexString;
}

/** Tính mask 32 bytes cho nút cây j >= 1 với tách miền DOMAIN_NODE (0x01). */
export function computeNodeMask(
  key: Uint8Array | HexString,
  nodeIndex: number
): Uint8Array {
  if (!Number.isSafeInteger(nodeIndex) || nodeIndex < 1) {
    throw new Error("nodeIndex must be a positive integer >= 1");
  }
  const keyHex = normalizeKeyHex(key);
  const packed = solidityPacked(
    ["bytes32", "uint8", "uint256"],
    [keyHex, DOMAIN_NODE, BigInt(nodeIndex)]
  );
  return getBytes(keccak256(packed));
}

function xorNodeWithMask(
  key: Uint8Array | HexString,
  nodeIndex: number,
  nodeValue: HexString
): HexString {
  const mask = computeNodeMask(key, nodeIndex);
  const bytes = getBytes(assertBytes32Hex(nodeValue, "nodeValue"));
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = bytes[i] ^ mask[i];
  }
  return hexlify(out).toLowerCase() as HexString;
}

/** Mã hóa một nút cây Merkle x[j] thành e[j] bằng khóa k. */
export function encryptNode(
  key: Uint8Array | HexString,
  nodeIndex: number,
  plainNode: HexString
): HexString {
  return xorNodeWithMask(key, nodeIndex, plainNode);
}

/** Giải mã một nút cây Merkle e[j] thành x[j] bằng khóa k. */
export function decryptNode(
  key: Uint8Array | HexString,
  nodeIndex: number,
  cipherNode: HexString
): HexString {
  return xorNodeWithMask(key, nodeIndex, cipherNode);
}

/** Tính mask 32 bytes cho khối thứ blockIndex của chunk thứ chunkIndex với tách miền DOMAIN_CHUNK (0x02). */
export function computeChunkMaskBlock(
  key: Uint8Array | HexString,
  chunkIndex: number,
  blockIndex: number
): Uint8Array {
  if (!Number.isSafeInteger(chunkIndex) || chunkIndex < 0) {
    throw new Error("chunkIndex must be a non-negative integer");
  }
  if (!Number.isSafeInteger(blockIndex) || blockIndex < 0) {
    throw new Error("blockIndex must be a non-negative integer");
  }
  const keyHex = normalizeKeyHex(key);
  const packed = solidityPacked(
    ["bytes32", "uint8", "uint256", "uint256"],
    [keyHex, DOMAIN_CHUNK, BigInt(chunkIndex), BigInt(blockIndex)]
  );
  return getBytes(keccak256(packed));
}

function xorChunkWithStream(
  key: Uint8Array | HexString,
  chunkIndex: number,
  input: Uint8Array
): Uint8Array {
  if (input.length === 0) {
    return new Uint8Array(0);
  }
  const out = new Uint8Array(input.length);
  let mask: Uint8Array | null = null;
  for (let pos = 0; pos < input.length; pos++) {
    if (pos % 32 === 0) {
      mask = computeChunkMaskBlock(key, chunkIndex, Math.floor(pos / 32));
    }
    out[pos] = input[pos] ^ mask![pos % 32];
  }
  return out;
}

/** Mã hóa một chunk dữ liệu thành mảng byte bản mã. */
export function encryptChunk(
  key: Uint8Array | HexString,
  chunkIndex: number,
  plainChunk: Uint8Array
): Uint8Array {
  if (!(plainChunk instanceof Uint8Array)) {
    throw new TypeError("plainChunk must be a Uint8Array");
  }
  return xorChunkWithStream(key, chunkIndex, plainChunk);
}

/** Giải mã một chunk bản mã (Uint8Array hoặc HexString) về mảng byte bản rõ. */
export function decryptChunk(
  key: Uint8Array | HexString,
  chunkIndex: number,
  cipherChunk: Uint8Array | HexString
): Uint8Array {
  let bytes: Uint8Array;
  if (typeof cipherChunk === "string") {
    if (!isHexString(cipherChunk)) {
      throw new Error("cipherChunk must be a valid hex string");
    }
    bytes = getBytes(cipherChunk);
  } else if (cipherChunk instanceof Uint8Array) {
    bytes = cipherChunk;
  } else {
    throw new TypeError("cipherChunk must be a Uint8Array or HexString");
  }
  return xorChunkWithStream(key, chunkIndex, bytes);
}

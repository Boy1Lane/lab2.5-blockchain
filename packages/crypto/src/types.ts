export type HexString = `0x${string}`;

export const CHUNK_SIZE = 1024;
export const DOMAIN_NODE = 0x01;
export const DOMAIN_CHUNK = 0x02;
export const SHA256_EMPTY: HexString =
  "0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

export const FraudType = {
  NONE: "NONE",
  ROOT: "ROOT",
  INTERNAL: "INTERNAL",
  LEAF: "LEAF",
} as const;

export type FraudType = (typeof FraudType)[keyof typeof FraudType];

export interface TreeDimensions {
  numChunks: number;
  treeDepth: number;
}

export interface SplitChunksResult extends TreeDimensions {
  fileSize: number;
  chunks: Uint8Array[];
}

export interface Sha256MerkleTree extends SplitChunksResult {
  /** Mảng 1-based gồm 2N phần tử bytes32 (nodes[0] = ZeroHash, root = nodes[1]) */
  nodes: HexString[];
  root: HexString;
}

export interface PositionalMerkleTree {
  leaves: HexString[];
  layers: HexString[][];
  root: HexString;
  depth: number;
}

export interface CiphertextBundle {
  version: 1;
  fileSize: number;
  numChunks: number;
  treeDepth: number;
  /** Mảng N bản mã chunk dạng hex ("0x" nếu chunk rỗng 0 byte) */
  encryptedChunks: HexString[];
  /** Mảng 2N bản mã nút cây Merkle dạng bytes32 hex (e[0] = bytes32(0)) */
  encryptedTree: HexString[];
}

export interface PreparedDealBundle {
  bundle: CiphertextBundle;
  expectedFileRoot: HexString;
  fileSize: number;
  numChunks: number;
  treeDepth: number;
  sessionKey: Uint8Array;
  sessionKeyHex: HexString;
  keyHash: HexString;
  chunksCipherRoot: HexString;
  treeCipherRoot: HexString;
}

export type TamperMode = "BAD_LEAF" | "BAD_INTERNAL" | "BAD_ROOT";

export interface TamperOptions {
  /** Chỉ số chunk cần sửa khi mode = "BAD_LEAF" (mặc định: chunk có dữ liệu phù hợp) */
  chunkIndex?: number;
  /** Nếu true ở mode = "BAD_LEAF", cố tình thay đổi độ dài chunk thay vì lật 1 byte */
  corruptLength?: boolean;
  /** Dữ liệu tệp giả tùy chỉnh cho mode = "BAD_INTERNAL" hoặc "BAD_ROOT" */
  fakeFileBytes?: Uint8Array;
  /** Chỉ số nút cha cần gây mâu thuẫn khi mode = "BAD_INTERNAL" (mặc định: 1) */
  targetParentIndex?: number;
}

export interface TamperedDealBundle {
  bundle: CiphertextBundle;
  /** Giá trị cam kết hợp lệ gốc d của người mua (để kích hoạt Fraud Proof) */
  expectedFileRoot: HexString;
  fileSize: number;
  numChunks: number;
  treeDepth: number;
  sessionKey: Uint8Array;
  sessionKeyHex: HexString;
  keyHash: HexString;
  chunksCipherRoot: HexString;
  treeCipherRoot: HexString;
  mode: TamperMode;
}

export interface RootDisputeProof {
  cipherRootNode: HexString;
  treeProof: HexString[];
}

export interface InternalDisputeProof {
  parentIndex: number;
  /** Thứ tự cố định theo SPEC: [cipherParent, cipherLeft, cipherRight] */
  cipherNodes: [HexString, HexString, HexString];
  parentProof: HexString[];
  leftProof: HexString[];
  rightProof: HexString[];
}

export interface LeafDisputeProof {
  chunkIndex: number;
  cipherChunk: HexString;
  cipherLeafNode: HexString;
  chunkProof: HexString[];
  treeProof: HexString[];
}

export type FraudProofPayload =
  | { fraudType: "ROOT"; rootProof: RootDisputeProof }
  | { fraudType: "INTERNAL"; internalProof: InternalDisputeProof }
  | { fraudType: "LEAF"; leafProof: LeafDisputeProof };

export type DecryptVerifyResult =
  | { valid: true; fileBytes: Uint8Array }
  | { valid: false; reason: string; proof: FraudProofPayload };

export type VerifyBundleResult =
  | {
      valid: true;
      chunksCipherRoot: HexString;
      treeCipherRoot: HexString;
    }
  | {
      valid: false;
      reason: string;
    };

/**
 * @file api-types.ts
 * @description Giao diện kiểu dữ liệu dùng chung (đóng băng ở Pha 0) giữa
 *              Crypto SDK, Relay Server, Web Frontend và E2E Tests.
 */

export type HexString = `0x${string}`;
export type Address = `0x${string}`;

export const CHUNK_SIZE = 1024;
export const DOMAIN_NODE = 0x01;
export const DOMAIN_CHUNK = 0x02;
export const SHA256_EMPTY: HexString =
  "0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

export enum DealState {
  CREATED = 0,
  FUNDED = 1,
  KEY_REVEALED = 2,
  COMPLETED = 3,
  REFUNDED = 4,
  CANCELLED = 5,
}

export enum FraudType {
  NONE = "NONE",
  ROOT = "ROOT",
  INTERNAL = "INTERNAL",
  LEAF = "LEAF",
}

export function buildDownloadAuthMessage(
  bundleId: string,
  address: string,
  nonce: string
): string {
  return [
    "FairSwap Download Auth",
    `Bundle: ${bundleId}`,
    `Address: ${address.toLowerCase()}`,
    `Nonce: ${nonce}`,
  ].join("\n");
}

// --- Smart Contract DTOs ---

export interface CreateDealParams {
  buyer: Address;
  price: string; // Wei dạng decimal string
  expectedFileRoot: HexString;
  fileSize: number;
  numChunks: number;
  treeDepth: number;
  chunksCipherRoot: HexString;
  treeCipherRoot: HexString;
  keyHash: HexString;
  tAccept: number;
  tReveal: number;
  tDispute: number;
}

export interface DealOnChain {
  dealId: number;
  seller: Address;
  buyer: Address;
  price: string;
  sellerDeposit: string;
  expectedFileRoot: HexString;
  fileSize: number;
  numChunks: number;
  treeDepth: number;
  chunksCipherRoot: HexString;
  treeCipherRoot: HexString;
  keyHash: HexString;
  revealedKey: HexString;
  tAccept: number;
  tReveal: number;
  tDispute: number;
  state: DealState;
}

// --- Crypto SDK Types ---

export interface CiphertextBundle {
  version: 1;
  fileSize: number;
  numChunks: number;
  treeDepth: number;
  /** Mảng N bản mã chunk dạng hex (0x nếu chunk rỗng 0 byte) */
  encryptedChunks: HexString[];
  /** Mảng 2N bản mã nút cây Merkle dạng bytes32 hex (e[0] = bytes32(0)) */
  encryptedTree: HexString[];
}

export interface RootDisputeProof {
  cipherRootNode: HexString;
  treeProof: HexString[];
}

export interface InternalDisputeProof {
  parentIndex: number;
  /** Thứ tự cố định: [cipherParent, cipherLeft, cipherRight] */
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
  | { fraudType: FraudType.ROOT; rootProof: RootDisputeProof }
  | { fraudType: FraudType.INTERNAL; internalProof: InternalDisputeProof }
  | { fraudType: FraudType.LEAF; leafProof: LeafDisputeProof };

export type DecryptVerifyResult =
  | { valid: true; fileBytes: Uint8Array }
  | { valid: false; reason: string; proof: FraudProofPayload };

// --- Relay Server REST API DTOs ---

export interface UploadBundleRequest {
  bundle: CiphertextBundle;
}

export interface UploadBundleResponse {
  bundleId: string;
  bundleSizeBytes: number;
}

export interface CreateListingRequest {
  title: string;
  description: string;
  fileName: string;
  fileSize: number;
  expectedFileRoot: HexString;
  priceWei: string;
  sellerDepositWei: string;
  sellerAddress: Address;
  buyerAddress: Address;
  bundleId: string;
  dealId?: number;
  contractAddress?: Address;
  chainId?: number;
}

export interface UpdateListingDealRequest {
  dealId: number;
  txHash: HexString;
  contractAddress: Address;
  chainId: number;
}

export interface ListingDTO {
  id: string;
  title: string;
  description: string;
  fileName: string;
  fileSize: number;
  expectedFileRoot: HexString;
  priceWei: string;
  sellerDepositWei: string;
  sellerAddress: Address;
  buyerAddress: Address;
  bundleId: string;
  dealId: number | null;
  txHash: HexString | null;
  contractAddress: Address | null;
  chainId: number | null;
  createdAt: string;
  updatedAt: string;
}

export interface AuthNonceResponse {
  nonce: string;
  expiresAt: string;
}

export interface DownloadBundleRequest {
  address: Address;
  signature: HexString;
  nonce: string;
}

export interface DownloadBundleResponse {
  bundleId: string;
  bundle: CiphertextBundle;
}

export interface ApiErrorResponse {
  error: string;
  code: string;
}

// --- Golden Test Vectors Schema ---

export interface GoldenTestVector {
  id: string;
  description: string;
  fileBase64: string;
  fileSize: number;
  numChunks: number;
  treeDepth: number;
  expectedFileRoot: HexString;
  sessionKey: HexString;
  keyHash: HexString;
  chunksCipherRoot: HexString;
  treeCipherRoot: HexString;
  bundle: CiphertextBundle;
  expectedValid: boolean;
  fraudCase:
    | null
    | {
        fraudType: "ROOT" | "INTERNAL" | "LEAF";
        rootDispute?: RootDisputeProof & { decryptedRootNode: HexString };
        internalDispute?: InternalDisputeProof & {
          decryptedNodes: [HexString, HexString, HexString];
        };
        leafDispute?: LeafDisputeProof & {
          decryptedChunkHex: HexString;
          decryptedLeafNode: HexString;
          expectedChunkLength: number;
        };
      };
}

export interface GoldenTestVectorsFile {
  specVersion: string;
  generatedAt: string;
  chunkSize: number;
  vectors: GoldenTestVector[];
}

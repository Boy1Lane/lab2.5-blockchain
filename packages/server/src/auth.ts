import crypto from "node:crypto";
import {
  DealState,
  buildDownloadAuthMessage,
  type Address,
  type AuthNonceResponse,
  type ListingDTO,
} from "@fairswap/shared";
import {
  Contract,
  JsonRpcProvider,
  ZeroAddress,
  getAddress,
  verifyMessage,
} from "ethers";
import { HttpError } from "./errors.js";
import { normalizeEvmAddress } from "./validation.js";

export const DEFAULT_NONCE_TTL_MS = 5 * 60 * 1000; // 5 phút

interface NonceRecord {
  nonce: string;
  addressLower: string;
  expiresAtMs: number;
}

export interface NonceAuthOptions {
  ttlMs?: number;
  maxActiveNonces?: number;
  now?: () => number;
}

/**
 * Quản lý thách thức Nonce có thời hạn (TTL = 5 phút) và xác thực chữ ký EIP-191
 * một lần duy nhất (anti-replay) để bảo vệ việc tải CiphertextBundle.
 */
export class NonceAuthManager {
  public readonly ttlMs: number;
  private readonly maxActiveNonces: number;
  private readonly now: () => number;
  private readonly nonces = new Map<string, NonceRecord>();

  constructor(options: NonceAuthOptions = {}) {
    this.ttlMs = options.ttlMs ?? DEFAULT_NONCE_TTL_MS;
    this.maxActiveNonces = options.maxActiveNonces ?? 10_000;
    this.now = options.now ?? (() => Date.now());
  }

  /**
   * Sinh nonce ngẫu nhiên 128-bit gắn chặt với địa chỉ ví yêu cầu.
   */
  issueNonce(rawAddress: string): AuthNonceResponse {
    const address = normalizeEvmAddress(rawAddress, "address");
    const currentMs = this.now();
    this.pruneExpired(currentMs);

    if (this.nonces.size >= this.maxActiveNonces) {
      const oldestKey = this.nonces.keys().next().value;
      if (oldestKey !== undefined) {
        this.nonces.delete(oldestKey);
      }
    }

    const nonce = crypto.randomBytes(16).toString("hex");
    const expiresAtMs = currentMs + this.ttlMs;

    this.nonces.set(nonce, {
      nonce,
      addressLower: address.toLowerCase(),
      expiresAtMs,
    });

    return {
      nonce,
      expiresAt: new Date(expiresAtMs).toISOString(),
    };
  }

  /**
   * Xác thực chữ ký EIP-191 và tiêu hủy nonce ngay sau 1 lần sử dụng (chống phát lại).
   * Trả về địa chỉ ví đã được khôi phục từ chữ ký.
   */
  verifyDownloadAuth(params: {
    bundleId: string;
    address: string;
    signature: string;
    nonce: string;
  }): Address {
    const claimedAddress = normalizeEvmAddress(params.address, "address");
    const currentMs = this.now();

    const record = this.nonces.get(params.nonce);
    if (!record) {
      this.pruneExpired(currentMs);
      throw new HttpError(
        401,
        "INVALID_NONCE",
        "Nonce is invalid or has already been used"
      );
    }

    // Xóa nonce ngay lập tức để đảm bảo chỉ dùng tối đa 1 lần (anti-replay)
    this.nonces.delete(params.nonce);
    this.pruneExpired(currentMs);

    if (currentMs > record.expiresAtMs) {
      throw new HttpError(
        401,
        "NONCE_EXPIRED",
        "Nonce has expired; please request a new nonce"
      );
    }

    if (record.addressLower !== claimedAddress.toLowerCase()) {
      throw new HttpError(
        401,
        "NONCE_ADDRESS_MISMATCH",
        "Nonce does not belong to the provided address"
      );
    }

    const message = buildDownloadAuthMessage(
      params.bundleId,
      claimedAddress,
      params.nonce
    );

    let recoveredAddress: string;
    try {
      recoveredAddress = verifyMessage(message, params.signature);
    } catch {
      throw new HttpError(
        401,
        "INVALID_SIGNATURE",
        "Failed to recover signer from EIP-191 signature"
      );
    }

    if (recoveredAddress.toLowerCase() !== claimedAddress.toLowerCase()) {
      throw new HttpError(
        401,
        "INVALID_SIGNATURE",
        "Signature does not match the claimed address"
      );
    }

    return getAddress(recoveredAddress) as Address;
  }

  /**
   * Kiểm tra người tải đã xác thực có phải là buyer hoặc seller hợp lệ của listing không.
   */
  authorizeListingParty(callerAddress: Address, listing: ListingDTO): void {
    const callerLower = callerAddress.toLowerCase();
    const isBuyer = callerLower === listing.buyerAddress.toLowerCase();
    const isSeller = callerLower === listing.sellerAddress.toLowerCase();

    if (!isBuyer && !isSeller) {
      throw new HttpError(
        403,
        "FORBIDDEN_DOWNLOAD",
        "Caller is neither the designated buyer nor seller for this deal"
      );
    }
  }

  public pruneExpired(currentMs = this.now()): void {
    for (const [key, entry] of this.nonces.entries()) {
      if (currentMs > entry.expiresAtMs) {
        this.nonces.delete(key);
      }
    }
  }

  public get activeNonceCount(): number {
    this.pruneExpired();
    return this.nonces.size;
  }
}

export interface OnChainDealVerifier {
  verifyDealForDownload(
    listing: ListingDTO,
    callerAddress: Address
  ): Promise<void>;
}

const FAIRSWAP_GET_DEAL_ABI = [
  "function getDeal(uint256 dealId) view returns ((address seller, address buyer, uint256 price, uint256 sellerDeposit, bytes32 expectedFileRoot, uint64 fileSize, uint32 numChunks, uint8 treeDepth, bytes32 chunksCipherRoot, bytes32 treeCipherRoot, bytes32 keyHash, bytes32 revealedKey, uint64 tAccept, uint64 tReveal, uint64 tDispute, uint8 state))",
] as const;

/**
 * Bộ xác minh trạng thái Deal trực tiếp từ Smart Contract qua JSON-RPC (tùy chọn bật/tắt).
 */
export class RpcOnChainDealVerifier implements OnChainDealVerifier {
  private readonly provider: JsonRpcProvider;

  constructor(rpcUrl: string) {
    this.provider = new JsonRpcProvider(rpcUrl);
  }

  async verifyDealForDownload(
    listing: ListingDTO,
    callerAddress: Address
  ): Promise<void> {
    if (listing.dealId === null || !listing.contractAddress) {
      throw new HttpError(
        403,
        "DEAL_NOT_LINKED_ONCHAIN",
        "Listing has not been linked to an on-chain deal yet"
      );
    }

    const contract = new Contract(
      listing.contractAddress,
      FAIRSWAP_GET_DEAL_ABI,
      this.provider
    );

    let onChainDeal: {
      seller: string;
      buyer: string;
      state: bigint | number;
    };
    try {
      onChainDeal = await contract.getDeal(listing.dealId);
    } catch {
      throw new HttpError(
        502,
        "ONCHAIN_VERIFICATION_FAILED",
        "Unable to query deal state from blockchain RPC"
      );
    }

    if (
      !onChainDeal.seller ||
      onChainDeal.seller === ZeroAddress ||
      !onChainDeal.buyer ||
      onChainDeal.buyer === ZeroAddress
    ) {
      throw new HttpError(
        403,
        "ONCHAIN_DEAL_NOT_FOUND",
        `Deal #${listing.dealId} does not exist on contract ${listing.contractAddress}`
      );
    }

    const callerLower = callerAddress.toLowerCase();
    const isOnChainBuyer = callerLower === onChainDeal.buyer.toLowerCase();
    const isOnChainSeller = callerLower === onChainDeal.seller.toLowerCase();
    if (!isOnChainBuyer && !isOnChainSeller) {
      throw new HttpError(
        403,
        "ONCHAIN_PARTY_MISMATCH",
        "Caller does not match on-chain deal buyer or seller"
      );
    }

    if (Number(onChainDeal.state) === DealState.CANCELLED) {
      throw new HttpError(
        403,
        "ONCHAIN_DEAL_CANCELLED",
        `Deal #${listing.dealId} has been cancelled on-chain`
      );
    }
  }
}

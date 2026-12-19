import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import type {
  CiphertextBundle,
  ListingDTO,
  UpdateListingDealRequest,
  UploadBundleResponse,
} from "@fairswap/shared";
import { HttpError } from "./errors.js";
import {
  assertSafeId,
  ciphertextBundleSchema,
  type ValidatedCreateListingRequest,
} from "./validation.js";

interface DatabaseFileSchema {
  version: 1;
  listings: ListingDTO[];
}

export interface ListingFilterOptions {
  buyerAddress?: string;
  sellerAddress?: string;
  bundleId?: string;
  dealId?: number;
}

/**
 * Tầng lưu trữ tệp cục bộ cho Relay Server:
 * - CiphertextBundle lưu riêng tại `<storageDir>/bundles/<bundleId>.json`
 * - Metadata công khai của listings lưu tại `<storageDir>/db.json` (tuyệt đối không lưu ciphertext)
 * - Hỗ trợ ghi nguyên tử (temp file + rename) và khóa tuần tự chống race condition
 */
export class FileStorage {
  public readonly storageDir: string;
  public readonly bundlesDir: string;
  public readonly dbFilePath: string;

  private writeQueue: Promise<void> = Promise.resolve();
  private initialized = false;

  constructor(storageDir: string) {
    this.storageDir = path.resolve(storageDir);
    this.bundlesDir = path.join(this.storageDir, "bundles");
    this.dbFilePath = path.join(this.storageDir, "db.json");
  }

  async init(): Promise<void> {
    if (this.initialized) {
      return;
    }
    await fs.mkdir(this.bundlesDir, { recursive: true });
    try {
      await fs.access(this.dbFilePath);
    } catch {
      const initialDb: DatabaseFileSchema = { version: 1, listings: [] };
      await this.writeJsonAtomic(this.dbFilePath, initialDb);
    }
    this.initialized = true;
  }

  /**
   * Kiểm tra chặt chẽ path traversal cho bundleId.
   */
  public resolveSafeBundlePath(bundleId: string): string {
    const safeId = assertSafeId(bundleId, "bundleId");
    const resolvedBundlesDir = path.resolve(this.bundlesDir);
    const candidatePath = path.resolve(resolvedBundlesDir, `${safeId}.json`);
    if (
      path.dirname(candidatePath) !== resolvedBundlesDir ||
      !candidatePath.startsWith(resolvedBundlesDir + path.sep)
    ) {
      throw new HttpError(
        400,
        "PATH_TRAVERSAL_BLOCKED",
        "Invalid bundleId path"
      );
    }
    return candidatePath;
  }

  async saveBundle(
    bundle: CiphertextBundle,
    customId?: string
  ): Promise<UploadBundleResponse> {
    await this.init();
    const bundleId =
      customId !== undefined
        ? assertSafeId(customId, "bundleId")
        : crypto.randomUUID();
    const targetPath = this.resolveSafeBundlePath(bundleId);

    const serialized = JSON.stringify(bundle);
    const buffer = Buffer.from(serialized, "utf8");
    await this.writeBufferAtomic(targetPath, buffer);

    return {
      bundleId,
      bundleSizeBytes: buffer.byteLength,
    };
  }

  async getBundle(bundleId: string): Promise<CiphertextBundle | null> {
    await this.init();
    const targetPath = this.resolveSafeBundlePath(bundleId);
    try {
      const raw = await fs.readFile(targetPath, "utf8");
      const parsed: unknown = JSON.parse(raw);
      return ciphertextBundleSchema.parse(parsed);
    } catch (err) {
      if (isEnoentError(err)) {
        return null;
      }
      throw err;
    }
  }

  async createListing(
    input: ValidatedCreateListingRequest
  ): Promise<ListingDTO> {
    await this.init();
    return this.runExclusive(async () => {
      const bundle = await this.getBundle(input.bundleId);
      if (!bundle) {
        throw new HttpError(
          404,
          "BUNDLE_NOT_FOUND",
          `Ciphertext bundle '${input.bundleId}' does not exist`
        );
      }

      if (bundle.fileSize !== input.fileSize) {
        throw new HttpError(
          400,
          "BUNDLE_FILESIZE_MISMATCH",
          `Listing fileSize (${input.fileSize}) does not match uploaded bundle fileSize (${bundle.fileSize})`
        );
      }

      const db = await this.readDbUnsafe();
      const duplicateBundleListing = db.listings.find(
        (item) => item.bundleId === input.bundleId
      );
      if (duplicateBundleListing) {
        throw new HttpError(
          409,
          "BUNDLE_ALREADY_LISTED",
          `Bundle '${input.bundleId}' is already bound to listing '${duplicateBundleListing.id}'`
        );
      }

      const nowIso = new Date().toISOString();
      const listing: ListingDTO = {
        id: crypto.randomUUID(),
        title: input.title,
        description: input.description,
        fileName: input.fileName,
        fileSize: input.fileSize,
        expectedFileRoot: input.expectedFileRoot,
        priceWei: input.priceWei,
        sellerDepositWei: input.sellerDepositWei,
        sellerAddress: input.sellerAddress,
        buyerAddress: input.buyerAddress,
        bundleId: input.bundleId,
        dealId: input.dealId ?? null,
        txHash: input.txHash ?? null,
        contractAddress: input.contractAddress ?? null,
        chainId: input.chainId ?? null,
        createdAt: nowIso,
        updatedAt: nowIso,
      };

      db.listings.unshift(sanitizePublicListing(listing));
      await this.writeJsonAtomic(this.dbFilePath, db);
      return sanitizePublicListing(listing);
    });
  }

  async updateListingDeal(
    listingId: string,
    update: UpdateListingDealRequest
  ): Promise<ListingDTO | null> {
    await this.init();
    const safeListingId = assertSafeId(listingId, "listingId");

    return this.runExclusive(async () => {
      const db = await this.readDbUnsafe();
      const index = db.listings.findIndex((item) => item.id === safeListingId);
      if (index === -1) {
        return null;
      }

      const updated: ListingDTO = sanitizePublicListing({
        ...db.listings[index],
        dealId: update.dealId,
        txHash: update.txHash,
        contractAddress: update.contractAddress,
        chainId: update.chainId,
        updatedAt: new Date().toISOString(),
      });

      db.listings[index] = updated;
      await this.writeJsonAtomic(this.dbFilePath, db);
      return updated;
    });
  }

  async listListings(
    filters: ListingFilterOptions = {}
  ): Promise<ListingDTO[]> {
    await this.init();
    const db = await this.readDbUnsafe();

    const buyerLower = filters.buyerAddress?.toLowerCase();
    const sellerLower = filters.sellerAddress?.toLowerCase();

    return db.listings
      .filter((item) => {
        if (buyerLower && item.buyerAddress.toLowerCase() !== buyerLower) {
          return false;
        }
        if (sellerLower && item.sellerAddress.toLowerCase() !== sellerLower) {
          return false;
        }
        if (filters.bundleId && item.bundleId !== filters.bundleId) {
          return false;
        }
        if (filters.dealId !== undefined && item.dealId !== filters.dealId) {
          return false;
        }
        return true;
      })
      .map(sanitizePublicListing);
  }

  async getListingById(listingId: string): Promise<ListingDTO | null> {
    await this.init();
    const safeListingId = assertSafeId(listingId, "listingId");
    const db = await this.readDbUnsafe();
    const found = db.listings.find((item) => item.id === safeListingId);
    return found ? sanitizePublicListing(found) : null;
  }

  async getListingByBundleId(bundleId: string): Promise<ListingDTO | null> {
    await this.init();
    const safeBundleId = assertSafeId(bundleId, "bundleId");
    const db = await this.readDbUnsafe();
    const found = db.listings.find((item) => item.bundleId === safeBundleId);
    return found ? sanitizePublicListing(found) : null;
  }

  private async readDbUnsafe(): Promise<DatabaseFileSchema> {
    try {
      const raw = await fs.readFile(this.dbFilePath, "utf8");
      const parsed = JSON.parse(raw) as Partial<DatabaseFileSchema>;
      if (!parsed || !Array.isArray(parsed.listings)) {
        return { version: 1, listings: [] };
      }
      return {
        version: 1,
        listings: parsed.listings.map(sanitizePublicListing),
      };
    } catch (err) {
      if (isEnoentError(err)) {
        return { version: 1, listings: [] };
      }
      throw err;
    }
  }

  private async writeJsonAtomic(
    targetPath: string,
    payload: unknown
  ): Promise<void> {
    const json = JSON.stringify(payload, null, 2) + "\n";
    await this.writeBufferAtomic(targetPath, Buffer.from(json, "utf8"));
  }

  private async writeBufferAtomic(
    targetPath: string,
    buffer: Buffer
  ): Promise<void> {
    await fs.mkdir(path.dirname(targetPath), { recursive: true });
    const tmpPath = `${targetPath}.${crypto.randomUUID()}.tmp`;
    try {
      await fs.writeFile(tmpPath, buffer);
      await renameWithRetry(tmpPath, targetPath);
    } catch (err) {
      await fs.rm(tmpPath, { force: true }).catch(() => undefined);
      throw err;
    }
  }

  private runExclusive<T>(task: () => Promise<T>): Promise<T> {
    const resultPromise = this.writeQueue.then(task, task);
    this.writeQueue = resultPromise.then(
      () => undefined,
      () => undefined
    );
    return resultPromise;
  }
}

/**
 * Chỉ giữ đúng 17 trường metadata công khai của ListingDTO.
 * Đảm bảo tuyệt đối không bao giờ rò rỉ encryptedChunks hoặc encryptedTree.
 */
function sanitizePublicListing(listing: ListingDTO): ListingDTO {
  return {
    id: listing.id,
    title: listing.title,
    description: listing.description,
    fileName: listing.fileName,
    fileSize: listing.fileSize,
    expectedFileRoot: listing.expectedFileRoot,
    priceWei: listing.priceWei,
    sellerDepositWei: listing.sellerDepositWei,
    sellerAddress: listing.sellerAddress,
    buyerAddress: listing.buyerAddress,
    bundleId: listing.bundleId,
    dealId: listing.dealId ?? null,
    txHash: listing.txHash ?? null,
    contractAddress: listing.contractAddress ?? null,
    chainId: listing.chainId ?? null,
    createdAt: listing.createdAt,
    updatedAt: listing.updatedAt,
  };
}

async function renameWithRetry(
  tmpPath: string,
  targetPath: string,
  maxAttempts = 5
): Promise<void> {
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      await fs.rename(tmpPath, targetPath);
      return;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      const retryable =
        code === "EPERM" || code === "EACCES" || code === "EBUSY";
      if (!retryable || attempt === maxAttempts) {
        throw err;
      }
      await new Promise((resolve) => setTimeout(resolve, 15 * attempt));
    }
  }
}

function isEnoentError(err: unknown): boolean {
  return (
    typeof err === "object" &&
    err !== null &&
    (err as NodeJS.ErrnoException).code === "ENOENT"
  );
}

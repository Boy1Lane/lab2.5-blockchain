import {
  Router,
  type NextFunction,
  type Request,
  type Response,
} from "express";
import type { DownloadBundleResponse } from "@fairswap/shared";
import type { NonceAuthManager, OnChainDealVerifier } from "./auth.js";
import { HttpError } from "./errors.js";
import type { FileStorage, ListingFilterOptions } from "./storage.js";
import {
  assertSafeId,
  normalizeEvmAddress,
  parseCreateListingPayload,
  parseDownloadBundlePayload,
  parseUpdateListingDealPayload,
  parseUploadBundlePayload,
} from "./validation.js";

export interface ApiRouterDependencies {
  storage: FileStorage;
  auth: NonceAuthManager;
  onChainVerifier?: OnChainDealVerifier | null;
}

type AsyncHandler = (
  req: Request,
  res: Response,
  next: NextFunction
) => Promise<void>;

function asyncRoute(fn: AsyncHandler) {
  return (req: Request, res: Response, next: NextFunction): void => {
    fn(req, res, next).catch(next);
  };
}

function getSingleQueryString(value: unknown): string | undefined {
  if (typeof value === "string") {
    const trimmed = value.trim();
    return trimmed.length > 0 ? trimmed : undefined;
  }
  return undefined;
}

export function createApiRouter(deps: ApiRouterDependencies): Router {
  const { storage, auth, onChainVerifier = null } = deps;
  const router = Router();

  /**
   * GET /api/health
   * Kiểm tra trạng thái hoạt động của Relay Server.
   */
  router.get("/health", (_req, res) => {
    res.status(200).json({
      status: "ok",
      service: "@fairswap/server",
      onChainVerifyEnabled: Boolean(onChainVerifier),
      timestamp: new Date().toISOString(),
    });
  });

  /**
   * POST /api/bundles
   * Alice upload CiphertextBundle sau khi mã hóa.
   */
  router.post(
    "/bundles",
    asyncRoute(async (req, res) => {
      const bundle = parseUploadBundlePayload(req.body);
      const saved = await storage.saveBundle(bundle);
      res.status(201).json(saved);
    })
  );

  /**
   * POST /api/listings
   * Alice đăng thông tin rao bán tệp tin (metadata công khai, không lưu ciphertext vào db.json).
   */
  router.post(
    "/listings",
    asyncRoute(async (req, res) => {
      const payload = parseCreateListingPayload(req.body);
      const listing = await storage.createListing(payload);
      res.status(201).json(listing);
    })
  );

  /**
   * PATCH /api/listings/:id/deal
   * Cập nhật dealId, txHash, contractAddress, chainId sau khi Alice gọi createDeal on-chain.
   */
  router.patch(
    "/listings/:id/deal",
    asyncRoute(async (req, res) => {
      const listingId = assertSafeId(String(req.params.id ?? ""), "listingId");
      const updatePayload = parseUpdateListingDealPayload(req.body);
      const updated = await storage.updateListingDeal(listingId, updatePayload);
      if (!updated) {
        throw new HttpError(
          404,
          "LISTING_NOT_FOUND",
          `Listing '${listingId}' was not found`
        );
      }
      res.status(200).json(updated);
    })
  );

  /**
   * GET /api/listings
   * Trả danh sách các tệp đang rao bán (chỉ trả metadata công khai — tuyệt đối không lộ ciphertext).
   * Hỗ trợ lọc tùy chọn: ?buyerAddress=0x...&sellerAddress=0x...&bundleId=...&dealId=...
   */
  router.get(
    "/listings",
    asyncRoute(async (req, res) => {
      const filters: ListingFilterOptions = {};

      const rawBuyer =
        getSingleQueryString(req.query.buyerAddress) ??
        getSingleQueryString(req.query.buyer);
      if (rawBuyer !== undefined) {
        filters.buyerAddress = normalizeEvmAddress(rawBuyer, "buyerAddress");
      }

      const rawSeller =
        getSingleQueryString(req.query.sellerAddress) ??
        getSingleQueryString(req.query.seller);
      if (rawSeller !== undefined) {
        filters.sellerAddress = normalizeEvmAddress(rawSeller, "sellerAddress");
      }

      const rawBundleId = getSingleQueryString(req.query.bundleId);
      if (rawBundleId !== undefined) {
        filters.bundleId = assertSafeId(rawBundleId, "bundleId");
      }

      const rawDealId = getSingleQueryString(req.query.dealId);
      if (rawDealId !== undefined) {
        const parsedDealId = Number(rawDealId);
        if (!Number.isInteger(parsedDealId) || parsedDealId < 0) {
          throw new HttpError(
            400,
            "VALIDATION_ERROR",
            "Query parameter 'dealId' must be a non-negative integer"
          );
        }
        filters.dealId = parsedDealId;
      }

      const listings = await storage.listListings(filters);
      res.status(200).json(listings);
    })
  );

  /**
   * GET /api/listings/:id
   * Trả chi tiết một listing (chỉ trả metadata công khai).
   */
  router.get(
    "/listings/:id",
    asyncRoute(async (req, res) => {
      const listingId = assertSafeId(String(req.params.id ?? ""), "listingId");
      const listing = await storage.getListingById(listingId);
      if (!listing) {
        throw new HttpError(
          404,
          "LISTING_NOT_FOUND",
          `Listing '${listingId}' was not found`
        );
      }
      res.status(200).json(listing);
    })
  );

  /**
   * GET /api/auth/nonce?address=0x...
   * Sinh chuỗi thách thức nonce ngẫu nhiên có TTL = 5 phút cho ví chuẩn bị ký EIP-191.
   */
  router.get("/auth/nonce", (req, res) => {
    const rawAddress = getSingleQueryString(req.query.address);
    if (!rawAddress) {
      throw new HttpError(
        400,
        "MISSING_ADDRESS",
        "Query parameter 'address' is required"
      );
    }
    const nonceResponse = auth.issueNonce(rawAddress);
    res.status(200).json(nonceResponse);
  });

  /**
   * POST /api/bundles/:bundleId/download
   * Xác thực chữ ký EIP-191 + nonce chống replay và chỉ cho phép buyer hoặc seller tải bản mã.
   */
  router.post(
    "/bundles/:bundleId/download",
    asyncRoute(async (req, res) => {
      const bundleId = assertSafeId(
        String(req.params.bundleId ?? ""),
        "bundleId"
      );
      const downloadReq = parseDownloadBundlePayload(req.body);

      const callerAddress = auth.verifyDownloadAuth({
        bundleId,
        address: downloadReq.address,
        signature: downloadReq.signature,
        nonce: downloadReq.nonce,
      });

      const bundle = await storage.getBundle(bundleId);
      if (!bundle) {
        throw new HttpError(
          404,
          "BUNDLE_NOT_FOUND",
          `Ciphertext bundle '${bundleId}' was not found`
        );
      }

      const listing = await storage.getListingByBundleId(bundleId);
      if (!listing) {
        throw new HttpError(
          403,
          "FORBIDDEN_DOWNLOAD",
          "Bundle is not bound to an authorized listing"
        );
      }

      auth.authorizeListingParty(callerAddress, listing);

      if (onChainVerifier) {
        await onChainVerifier.verifyDealForDownload(listing, callerAddress);
      }

      const responseBody: DownloadBundleResponse = {
        bundleId,
        bundle,
      };
      res.status(200).json(responseBody);
    })
  );

  return router;
}

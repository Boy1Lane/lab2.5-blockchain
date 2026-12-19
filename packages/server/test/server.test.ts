import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import {
  DealState,
  buildDownloadAuthMessage,
  type Address,
  type AuthNonceResponse,
  type CiphertextBundle,
  type DownloadBundleResponse,
  type GoldenTestVectorsFile,
  type HexString,
  type ListingDTO,
  type UploadBundleResponse,
} from "@fairswap/shared";
import goldenVectorsJson from "@fairswap/shared/test-vectors" with { type: "json" };
import { Wallet } from "ethers";
import request from "supertest";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  HttpError,
  createServerContext,
  type FairSwapServerContext,
  type OnChainDealVerifier,
} from "../src/index.js";

const goldenVectors = goldenVectorsJson as unknown as GoldenTestVectorsFile;
const smallVector = goldenVectors.vectors.find(
  (v) => v.id === "small_file_n1"
)!;
const multiChunkVector = goldenVectors.vectors.find(
  (v) => v.id === "multi_chunk_n8"
)!;
const fraudLeafVector = goldenVectors.vectors.find(
  (v) => v.id === "fraud_leaf_n8"
)!;

// 3 ví Hardhat chuẩn đại diện cho Alice (Seller), Bob (Buyer) và Eve (Eavesdropper)
const aliceWallet = new Wallet(
  "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
);
const bobWallet = new Wallet(
  "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
);
const eveWallet = new Wallet(
  "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"
);

const SAMPLE_CONTRACT_ADDRESS =
  "0x5FbDB2315678afecb367f032d93F642f64180aa3" as Address;
const SAMPLE_TX_HASH =
  "0x1111111111111111111111111111111111111111111111111111111111111111" as HexString;

describe("@fairswap/server — Ciphertext Relay API & EIP-191 Auth", () => {
  let tmpStorageDir: string;
  let currentClockMs: number;
  let ctx: FairSwapServerContext;

  beforeEach(async () => {
    tmpStorageDir = await fs.mkdtemp(
      path.join(os.tmpdir(), "fairswap-server-test-")
    );
    currentClockMs = Date.parse("2026-12-19T15:00:00.000Z");
    ctx = createServerContext({
      storageDir: tmpStorageDir,
      nonceTtlMs: 5 * 60 * 1000, // 5 phút
      now: () => currentClockMs,
    });
    await ctx.storage.init();
  });

  afterEach(async () => {
    await fs.rm(tmpStorageDir, { recursive: true, force: true });
  });

  async function uploadSampleBundle(
    bundle: CiphertextBundle = smallVector.bundle
  ): Promise<UploadBundleResponse> {
    const res = await request(ctx.app)
      .post("/api/bundles")
      .send({ bundle })
      .expect(201);
    return res.body as UploadBundleResponse;
  }

  async function createSampleListing(
    bundleId: string,
    overrides: Partial<{
      title: string;
      fileSize: number;
      expectedFileRoot: HexString;
      sellerAddress: Address;
      buyerAddress: Address;
    }> = {}
  ): Promise<ListingDTO> {
    const res = await request(ctx.app)
      .post("/api/listings")
      .send({
        title: overrides.title ?? "Tài liệu thiết kế mật mã FairSwap",
        description: "Bản PDF đầy đủ kèm phụ lục kiểm chứng",
        fileName: "fairswap-paper.pdf",
        fileSize: overrides.fileSize ?? smallVector.fileSize,
        expectedFileRoot:
          overrides.expectedFileRoot ?? smallVector.expectedFileRoot,
        priceWei: "1000000000000000000", // 1 ETH
        sellerDepositWei: "200000000000000000", // 0.2 ETH
        sellerAddress:
          overrides.sellerAddress ?? (aliceWallet.address as Address),
        buyerAddress: overrides.buyerAddress ?? (bobWallet.address as Address),
        bundleId,
      })
      .expect(201);
    return res.body as ListingDTO;
  }

  async function requestNonce(address: string): Promise<AuthNonceResponse> {
    const res = await request(ctx.app)
      .get("/api/auth/nonce")
      .query({ address })
      .expect(200);
    return res.body as AuthNonceResponse;
  }

  describe("1. Health check & Error handling cơ bản", () => {
    it("trả về trạng thái hoạt động tại GET /api/health và 404 cho route lạ", async () => {
      const healthRes = await request(ctx.app).get("/api/health").expect(200);
      expect(healthRes.body.status).toBe("ok");
      expect(healthRes.body.onChainVerifyEnabled).toBe(false);

      const unknownRes = await request(ctx.app)
        .get("/api/does-not-exist")
        .expect(404);
      expect(unknownRes.body.code).toBe("ROUTE_NOT_FOUND");
    });

    it("trả về 400 INVALID_JSON khi gửi chuỗi JSON sai cú pháp", async () => {
      const res = await request(ctx.app)
        .post("/api/bundles")
        .set("Content-Type", "application/json")
        .send("{ broken json")
        .expect(400);
      expect(res.body.code).toBe("INVALID_JSON");
    });

    it("trả về 413 PAYLOAD_TOO_LARGE khi vượt giới hạn kích thước upload", async () => {
      const tinyLimitCtx = createServerContext({
        storageDir: tmpStorageDir,
        maxBundleSizeMb: 0.001, // ~1 KB
      });

      const res = await request(tinyLimitCtx.app)
        .post("/api/bundles")
        .send({ bundle: multiChunkVector.bundle })
        .expect(413);
      expect(res.body.code).toBe("PAYLOAD_TOO_LARGE");
    });
  });

  describe("2. Upload CiphertextBundle & Bảo mật lưu trữ (POST /api/bundles)", () => {
    it("lưu thành công cả tệp nhỏ (N=1), tệp nhiều chunk (N=8) và bản mã mô phỏng gian lận", async () => {
      const savedSmall = await uploadSampleBundle(smallVector.bundle);
      expect(savedSmall.bundleId).toMatch(/^[0-9a-f-]{36}$/);
      expect(savedSmall.bundleSizeBytes).toBeGreaterThan(50);

      const bundleFileDisk = await fs.readFile(
        path.join(tmpStorageDir, "bundles", `${savedSmall.bundleId}.json`),
        "utf8"
      );
      expect(JSON.parse(bundleFileDisk)).toEqual(smallVector.bundle);

      // Hỗ trợ cả body gửi trực tiếp CiphertextBundle lẫn dạng bọc { bundle }
      const directRes = await request(ctx.app)
        .post("/api/bundles")
        .send(multiChunkVector.bundle)
        .expect(201);
      expect(directRes.body.bundleId).toBeTruthy();

      // Hỗ trợ upload bundle đã tamper (Cheat Simulator của Alice)
      const fraudSaved = await uploadSampleBundle(fraudLeafVector.bundle);
      expect(fraudSaved.bundleId).toBeTruthy();
    });

    it("từ chối CiphertextBundle sai cấu trúc (numChunks không phải lũy thừa 2, lệch số phần tử, e[0] != 0)", async () => {
      // Sai độ dài encryptedChunks
      const badChunksBundle = {
        ...smallVector.bundle,
        encryptedChunks: [],
      };
      await request(ctx.app)
        .post("/api/bundles")
        .send({ bundle: badChunksBundle })
        .expect(400);

      // Sai độ dài encryptedTree (không bằng 2 * numChunks)
      const badTreeLenBundle = {
        ...smallVector.bundle,
        encryptedTree: [smallVector.bundle.encryptedTree[0]],
      };
      await request(ctx.app)
        .post("/api/bundles")
        .send({ bundle: badTreeLenBundle })
        .expect(400);

      // encryptedTree[0] khác ZeroHash
      const nonZeroFirstNode = {
        ...smallVector.bundle,
        encryptedTree: [
          smallVector.bundle.encryptedTree[1],
          smallVector.bundle.encryptedTree[1],
        ],
      };
      const res = await request(ctx.app)
        .post("/api/bundles")
        .send({ bundle: nonZeroFirstNode })
        .expect(400);
      expect(res.body.code).toBe("VALIDATION_ERROR");
    });

    it("chặn hoàn toàn tấn công Path Traversal trên bundleId và listingId", async () => {
      expect(() =>
        ctx.storage.resolveSafeBundlePath("../../package")
      ).toThrowError(HttpError);
      expect(() => ctx.storage.resolveSafeBundlePath("..\\db")).toThrowError(
        HttpError
      );

      const badListingRes = await request(ctx.app)
        .post("/api/listings")
        .send({
          title: "Path Traversal Attempt",
          description: "",
          fileName: "hack.txt",
          fileSize: smallVector.fileSize,
          expectedFileRoot: smallVector.expectedFileRoot,
          priceWei: "1000",
          sellerDepositWei: "200",
          sellerAddress: aliceWallet.address,
          buyerAddress: bobWallet.address,
          bundleId: "../db",
        })
        .expect(400);
      expect(badListingRes.body.code).toBe("VALIDATION_ERROR");

      await request(ctx.app)
        .post("/api/bundles/..%2Fdb/download")
        .send({
          address: bobWallet.address,
          signature: "0x1234",
          nonce: "abc",
        })
        .expect(400);
    });
  });

  describe("3. Quản lý Marketplace Listings & Không rò rỉ Ciphertext", () => {
    it("tạo listing, cập nhật thông tin deal on-chain, lọc theo người mua và tuyệt đối không lộ bản mã", async () => {
      const { bundleId } = await uploadSampleBundle(multiChunkVector.bundle);
      const created = await createSampleListing(bundleId, {
        fileSize: multiChunkVector.fileSize,
        expectedFileRoot: multiChunkVector.expectedFileRoot,
      });

      expect(created.id).toBeTruthy();
      expect(created.dealId).toBeNull();
      expect(created.txHash).toBeNull();
      expect("encryptedChunks" in created).toBe(false);
      expect("encryptedTree" in created).toBe(false);
      expect("bundle" in created).toBe(false);

      // Cập nhật deal sau khi Alice gọi createDeal on-chain
      const patchRes = await request(ctx.app)
        .patch(`/api/listings/${created.id}/deal`)
        .send({
          dealId: 7,
          txHash: SAMPLE_TX_HASH,
          contractAddress: SAMPLE_CONTRACT_ADDRESS,
          chainId: 31337,
        })
        .expect(200);

      const patched = patchRes.body as ListingDTO;
      expect(patched.dealId).toBe(7);
      expect(patched.txHash).toBe(SAMPLE_TX_HASH);
      expect(patched.contractAddress).toBe(SAMPLE_CONTRACT_ADDRESS);
      expect(patched.chainId).toBe(31337);

      // GET /api/listings không bao giờ chứa ciphertext
      const listRes = await request(ctx.app).get("/api/listings").expect(200);
      const listings = listRes.body as ListingDTO[];
      expect(listings).toHaveLength(1);
      expect(JSON.stringify(listings)).not.toContain(
        multiChunkVector.bundle.encryptedChunks[0]
      );
      expect(JSON.stringify(listings)).not.toContain("encryptedChunks");
      expect(JSON.stringify(listings)).not.toContain("encryptedTree");

      // GET /api/listings/:id cũng không chứa ciphertext
      const detailRes = await request(ctx.app)
        .get(`/api/listings/${created.id}`)
        .expect(200);
      expect(detailRes.body.id).toBe(created.id);
      expect("encryptedChunks" in detailRes.body).toBe(false);
      expect("encryptedTree" in detailRes.body).toBe(false);

      // Kiểm tra trực tiếp file db.json trên đĩa không lưu bất kỳ bản mã nào
      const rawDbDisk = await fs.readFile(ctx.storage.dbFilePath, "utf8");
      expect(rawDbDisk).not.toContain("encryptedChunks");
      expect(rawDbDisk).not.toContain("encryptedTree");

      // Kiểm tra bộ lọc theo buyerAddress (không phân biệt hoa/thường)
      const bobListRes = await request(ctx.app)
        .get("/api/listings")
        .query({ buyerAddress: bobWallet.address.toLowerCase() })
        .expect(200);
      expect(bobListRes.body).toHaveLength(1);

      const eveListRes = await request(ctx.app)
        .get("/api/listings")
        .query({ buyerAddress: eveWallet.address })
        .expect(200);
      expect(eveListRes.body).toHaveLength(0);
    });

    it("chặn tạo listing với bundleId không tồn tại, lệch fileSize hoặc gắn trùng bundleId (chống Eve chiếm quyền tải)", async () => {
      // bundleId chưa tồn tại -> 404
      const missingRes = await request(ctx.app)
        .post("/api/listings")
        .send({
          title: "Ghost bundle",
          description: "",
          fileName: "ghost.bin",
          fileSize: 43,
          expectedFileRoot: smallVector.expectedFileRoot,
          priceWei: "1000",
          sellerDepositWei: "200",
          sellerAddress: aliceWallet.address,
          buyerAddress: bobWallet.address,
          bundleId: "non-existent-bundle-id",
        })
        .expect(404);
      expect(missingRes.body.code).toBe("BUNDLE_NOT_FOUND");

      const { bundleId } = await uploadSampleBundle(smallVector.bundle);

      // Lệch fileSize -> 400
      const mismatchRes = await request(ctx.app)
        .post("/api/listings")
        .send({
          title: "Wrong size",
          description: "",
          fileName: "wrong.bin",
          fileSize: 999,
          expectedFileRoot: smallVector.expectedFileRoot,
          priceWei: "1000",
          sellerDepositWei: "200",
          sellerAddress: aliceWallet.address,
          buyerAddress: bobWallet.address,
          bundleId,
        })
        .expect(400);
      expect(mismatchRes.body.code).toBe("BUNDLE_FILESIZE_MISMATCH");

      // Tạo listing hợp lệ lần đầu cho Bob
      await createSampleListing(bundleId);

      // Eve cố đăng một listing giả trỏ vào cùng bundleId của Alice với buyer là Eve -> bị chặn 409!
      const hijackRes = await request(ctx.app)
        .post("/api/listings")
        .send({
          title: "Eve hijack listing",
          description: "",
          fileName: "hijack.bin",
          fileSize: smallVector.fileSize,
          expectedFileRoot: smallVector.expectedFileRoot,
          priceWei: "1000",
          sellerDepositWei: "200",
          sellerAddress: aliceWallet.address,
          buyerAddress: eveWallet.address,
          bundleId,
        })
        .expect(409);
      expect(hijackRes.body.code).toBe("BUNDLE_ALREADY_LISTED");
    });

    it("đảm bảo an toàn đồng thời (atomic & serialized writes) khi tạo nhiều listings song song", async () => {
      const uploads = await Promise.all(
        Array.from({ length: 6 }, () => uploadSampleBundle(smallVector.bundle))
      );

      await Promise.all(
        uploads.map((u, idx) =>
          createSampleListing(u.bundleId, { title: `Concurrent Deal #${idx}` })
        )
      );

      const listRes = await request(ctx.app).get("/api/listings").expect(200);
      expect(listRes.body).toHaveLength(6);
    });
  });

  describe("4. Xác thực EIP-191 & Bảo vệ tải bản mã chống nghe lén (Download Protection)", () => {
    it("cho phép Bob (buyer) và Alice (seller) lấy nonce, ký EIP-191 hợp lệ và tải đúng CiphertextBundle", async () => {
      const { bundleId } = await uploadSampleBundle(multiChunkVector.bundle);
      await createSampleListing(bundleId, {
        fileSize: multiChunkVector.fileSize,
        expectedFileRoot: multiChunkVector.expectedFileRoot,
      });

      // Bob xin nonce & ký chuẩn EIP-191
      const { nonce: bobNonce } = await requestNonce(bobWallet.address);
      const bobMessage = buildDownloadAuthMessage(
        bundleId,
        bobWallet.address,
        bobNonce
      );
      const bobSignature = await bobWallet.signMessage(bobMessage);

      const bobDownloadRes = await request(ctx.app)
        .post(`/api/bundles/${bundleId}/download`)
        .send({
          address: bobWallet.address,
          signature: bobSignature,
          nonce: bobNonce,
        })
        .expect(200);

      const downloaded = bobDownloadRes.body as DownloadBundleResponse;
      expect(downloaded.bundleId).toBe(bundleId);
      expect(downloaded.bundle).toEqual(multiChunkVector.bundle);

      // Alice (seller) cũng có thể tải lại bản mã của chính mình
      const { nonce: aliceNonce } = await requestNonce(aliceWallet.address);
      const aliceMessage = buildDownloadAuthMessage(
        bundleId,
        aliceWallet.address,
        aliceNonce
      );
      const aliceSignature = await aliceWallet.signMessage(aliceMessage);

      await request(ctx.app)
        .post(`/api/bundles/${bundleId}/download`)
        .send({
          address: aliceWallet.address,
          signature: aliceSignature,
          nonce: aliceNonce,
        })
        .expect(200);
    });

    it("chặn Eve (bên thứ 3 nghe lén) với HTTP 403 Forbidden dù Eve ký đúng chữ ký ví của Eve", async () => {
      const { bundleId } = await uploadSampleBundle(smallVector.bundle);
      await createSampleListing(bundleId);

      const { nonce: eveNonce } = await requestNonce(eveWallet.address);
      const eveMessage = buildDownloadAuthMessage(
        bundleId,
        eveWallet.address,
        eveNonce
      );
      const eveSignature = await eveWallet.signMessage(eveMessage);

      const eveRes = await request(ctx.app)
        .post(`/api/bundles/${bundleId}/download`)
        .send({
          address: eveWallet.address,
          signature: eveSignature,
          nonce: eveNonce,
        })
        .expect(403);

      expect(eveRes.body.code).toBe("FORBIDDEN_DOWNLOAD");
    });

    it("chặn chữ ký giả mạo, chữ ký hỏng, dùng sai nonce, nonce hết hạn (TTL > 5 phút) và tấn công phát lại (Replay Attack)", async () => {
      const { bundleId } = await uploadSampleBundle(smallVector.bundle);
      await createSampleListing(bundleId);

      // 1) Eve giả danh địa chỉ Bob nhưng ký bằng khóa bí mật của Eve -> 401 INVALID_SIGNATURE
      const { nonce: n1 } = await requestNonce(bobWallet.address);
      const forgedSig = await eveWallet.signMessage(
        buildDownloadAuthMessage(bundleId, bobWallet.address, n1)
      );
      const forgedRes = await request(ctx.app)
        .post(`/api/bundles/${bundleId}/download`)
        .send({
          address: bobWallet.address,
          signature: forgedSig,
          nonce: n1,
        })
        .expect(401);
      expect(forgedRes.body.code).toBe("INVALID_SIGNATURE");

      // 2) Chữ ký sai định dạng rác -> 401 INVALID_SIGNATURE
      const { nonce: n2 } = await requestNonce(bobWallet.address);
      const malformedRes = await request(ctx.app)
        .post(`/api/bundles/${bundleId}/download`)
        .send({
          address: bobWallet.address,
          signature: "0xdeadbeef",
          nonce: n2,
        })
        .expect(401);
      expect(malformedRes.body.code).toBe("INVALID_SIGNATURE");

      // 3) Nonce hết hạn sau 5 phút + 1 mili-giây -> 401 NONCE_EXPIRED
      const { nonce: expiredNonce } = await requestNonce(bobWallet.address);
      currentClockMs += 5 * 60 * 1000 + 1;
      const expiredSig = await bobWallet.signMessage(
        buildDownloadAuthMessage(bundleId, bobWallet.address, expiredNonce)
      );
      const expiredRes = await request(ctx.app)
        .post(`/api/bundles/${bundleId}/download`)
        .send({
          address: bobWallet.address,
          signature: expiredSig,
          nonce: expiredNonce,
        })
        .expect(401);
      expect(expiredRes.body.code).toBe("NONCE_EXPIRED");

      // 4) Tấn công Replay: dùng lại đúng cặp (nonce, signature) vừa tải thành công -> 401 INVALID_NONCE
      const { nonce: validNonce } = await requestNonce(bobWallet.address);
      const validSig = await bobWallet.signMessage(
        buildDownloadAuthMessage(bundleId, bobWallet.address, validNonce)
      );

      await request(ctx.app)
        .post(`/api/bundles/${bundleId}/download`)
        .send({
          address: bobWallet.address,
          signature: validSig,
          nonce: validNonce,
        })
        .expect(200);

      const replayRes = await request(ctx.app)
        .post(`/api/bundles/${bundleId}/download`)
        .send({
          address: bobWallet.address,
          signature: validSig,
          nonce: validNonce,
        })
        .expect(401);
      expect(replayRes.body.code).toBe("INVALID_NONCE");

      // 5) Dùng chữ ký hợp lệ của bundle A để xin tải bundle B -> 401 INVALID_SIGNATURE
      const { bundleId: otherBundleId } = await uploadSampleBundle(
        smallVector.bundle
      );
      await createSampleListing(otherBundleId);
      const { nonce: crossNonce } = await requestNonce(bobWallet.address);
      const sigForBundleA = await bobWallet.signMessage(
        buildDownloadAuthMessage(bundleId, bobWallet.address, crossNonce)
      );
      const crossBundleRes = await request(ctx.app)
        .post(`/api/bundles/${otherBundleId}/download`)
        .send({
          address: bobWallet.address,
          signature: sigForBundleA,
          nonce: crossNonce,
        })
        .expect(401);
      expect(crossBundleRes.body.code).toBe("INVALID_SIGNATURE");
    });

    it("hỗ trợ tùy chọn xác minh trạng thái Deal on-chain (OnChainDealVerifier)", async () => {
      let mockOnChainState = DealState.CREATED;
      const mockVerifier: OnChainDealVerifier = {
        async verifyDealForDownload(listing, callerAddress) {
          if (listing.dealId === null) {
            throw new HttpError(
              403,
              "DEAL_NOT_LINKED_ONCHAIN",
              "Deal not linked"
            );
          }
          if (mockOnChainState === DealState.CANCELLED) {
            throw new HttpError(
              403,
              "ONCHAIN_DEAL_CANCELLED",
              "Deal was cancelled"
            );
          }
          if (
            callerAddress.toLowerCase() !== listing.buyerAddress.toLowerCase()
          ) {
            throw new HttpError(403, "ONCHAIN_PARTY_MISMATCH", "Wrong buyer");
          }
        },
      };

      const verifiedCtx = createServerContext({
        storageDir: tmpStorageDir,
        now: () => currentClockMs,
        onChainVerifier: mockVerifier,
      });

      const uploadRes = await request(verifiedCtx.app)
        .post("/api/bundles")
        .send({ bundle: smallVector.bundle })
        .expect(201);
      const bundleId = uploadRes.body.bundleId as string;

      const listingRes = await request(verifiedCtx.app)
        .post("/api/listings")
        .send({
          title: "On-chain verified listing",
          description: "",
          fileName: "verified.txt",
          fileSize: smallVector.fileSize,
          expectedFileRoot: smallVector.expectedFileRoot,
          priceWei: "1000",
          sellerDepositWei: "200",
          sellerAddress: aliceWallet.address,
          buyerAddress: bobWallet.address,
          bundleId,
          dealId: 0,
          contractAddress: SAMPLE_CONTRACT_ADDRESS,
          chainId: 31337,
        })
        .expect(201);
      expect(listingRes.body.dealId).toBe(0);

      // Khi deal đang CREATED -> Bob tải thành công để verifyCipherBundle trước khi fundDeal
      const nonce1 = (
        await request(verifiedCtx.app)
          .get("/api/auth/nonce")
          .query({ address: bobWallet.address })
          .expect(200)
      ).body.nonce as string;
      const sig1 = await bobWallet.signMessage(
        buildDownloadAuthMessage(bundleId, bobWallet.address, nonce1)
      );
      await request(verifiedCtx.app)
        .post(`/api/bundles/${bundleId}/download`)
        .send({ address: bobWallet.address, signature: sig1, nonce: nonce1 })
        .expect(200);

      // Khi deal đã bị hủy (CANCELLED) -> chặn tải với 403
      mockOnChainState = DealState.CANCELLED;
      const nonce2 = (
        await request(verifiedCtx.app)
          .get("/api/auth/nonce")
          .query({ address: bobWallet.address })
          .expect(200)
      ).body.nonce as string;
      const sig2 = await bobWallet.signMessage(
        buildDownloadAuthMessage(bundleId, bobWallet.address, nonce2)
      );
      const cancelledRes = await request(verifiedCtx.app)
        .post(`/api/bundles/${bundleId}/download`)
        .send({ address: bobWallet.address, signature: sig2, nonce: nonce2 })
        .expect(403);
      expect(cancelledRes.body.code).toBe("ONCHAIN_DEAL_CANCELLED");
    });
  });
});

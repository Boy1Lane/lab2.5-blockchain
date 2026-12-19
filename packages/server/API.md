# Tài liệu Tích hợp REST API — Off-chain Ciphertext Relay Server (`@fairswap/server`)

Tài liệu này mô tả đầy đủ các endpoint, định dạng JSON Request/Response (tuân thủ 100% `packages/shared/api-types.ts`), và quy trình ký xác thực **EIP-191** để **Thành viên 4 (Web Frontend)** và **Thành viên 5 (E2E Tests)** tích hợp.

---

## 1. Thông tin chung & Cấu hình môi trường

- **Base URL mặc định:** `http://localhost:3001`
- **Khởi chạy server độc lập:**
  ```bash
  npm --workspace=@fairswap/server run dev
  ```
- **Biến môi trường hỗ trợ (`.env`):**
  | Biến | Mặc định | Ý nghĩa |
  | :--- | :--- | :--- |
  | `PORT` | `3001` | Cổng HTTP của Relay Server |
  | `MAX_BUNDLE_SIZE_MB` | `20` | Giới hạn kích thước JSON upload tối đa (MB) |
  | `STORAGE_DIR` | `packages/server/storage` | Thư mục lưu `bundles/<bundleId>.json` và `db.json` |
  | `NONCE_TTL_MS` | `300000` (5 phút) | Thời gian sống của mỗi nonce xác thực |
  | `VERIFY_ONCHAIN_DEAL` | `false` | Đặt `true` (kèm `RPC_URL`) nếu muốn server đối chiếu thêm `getDeal(dealId)` trên Smart Contract trước khi cho tải |
  | `RPC_URL` | `http://127.0.0.1:8545` | JSON-RPC endpoint khi bật `VERIFY_ONCHAIN_DEAL=true` |

- **Định dạng lỗi chuẩn (`ApiErrorResponse`):**
  Mọi phản hồi lỗi (`4xx`, `5xx`) đều trả về JSON theo cấu trúc:
  ```json
  {
    "error": "Mô tả chi tiết nguyên nhân lỗi",
    "code": "MA_LOI_CHUAN_HOA"
  }
  ```

---

## 2. Chi tiết các Endpoints

### 2.1. `GET /api/health`
Kiểm tra trạng thái sẵn sàng của Relay Server.

- **Response `200 OK`:**
  ```json
  {
    "status": "ok",
    "service": "@fairswap/server",
    "onChainVerifyEnabled": false,
    "timestamp": "2026-12-19T15:00:00.000Z"
  }
  ```

---

### 2.2. `POST /api/bundles`
Alice tải lên `CiphertextBundle` sau khi dùng `@fairswap/crypto` mã hóa tệp và cây Merkle.

- **Request Body (`UploadBundleRequest`):**
  ```json
  {
    "bundle": {
      "version": 1,
      "fileSize": 43,
      "numChunks": 1,
      "treeDepth": 0,
      "encryptedChunks": [
        "0x9ab41500a9d5dcc924c093994829b7e9cdeabc8c22f95c598c086461153724d82b622bedbd8bb80eb886df"
      ],
      "encryptedTree": [
        "0x0000000000000000000000000000000000000000000000000000000000000000",
        "0x1eefee07380ca8ec5f1f12a8d9296318b290b5d4a98b0d69459ee48ec2eb0664"
      ]
    }
  }
  ```
  *(Ghi chú: Server cũng chấp nhận truyền trực tiếp đối tượng `CiphertextBundle` ở cấp gốc để thuận tiện khi test).*

- **Response `201 Created` (`UploadBundleResponse`):**
  ```json
  {
    "bundleId": "550e8400-e29b-41d4-a716-446655440000",
    "bundleSizeBytes": 312
  }
  ```

---

### 2.3. `POST /api/listings`
Alice đăng metadata công khai cho giao dịch bán tệp tin (mỗi `bundleId` chỉ được gắn với duy nhất 1 listing để chống chiếm quyền tải).

- **Request Body (`CreateListingRequest`):**
  ```json
  {
    "title": "Bản thiết kế kiến trúc FairSwap",
    "description": "Tệp PDF tài liệu kỹ thuật đầy đủ",
    "fileName": "fairswap-spec.pdf",
    "fileSize": 43,
    "expectedFileRoot": "0xabfe6bb04867b6fcadb9489400eb1f312d330a4532c58aa37404664595d76de0",
    "priceWei": "1000000000000000000",
    "sellerDepositWei": "200000000000000000",
    "sellerAddress": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
    "buyerAddress": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
    "bundleId": "550e8400-e29b-41d4-a716-446655440000"
  }
  ```
  *(Có thể truyền luôn `dealId`, `txHash`, `contractAddress`, `chainId` nếu đã tạo deal on-chain trước, hoặc cập nhật sau qua `PATCH`).*

- **Response `201 Created` (`ListingDTO`):**
  ```json
  {
    "id": "8f14e45f-ceea-467a-a537-52412d6d4b92",
    "title": "Bản thiết kế kiến trúc FairSwap",
    "description": "Tệp PDF tài liệu kỹ thuật đầy đủ",
    "fileName": "fairswap-spec.pdf",
    "fileSize": 43,
    "expectedFileRoot": "0xabfe6bb04867b6fcadb9489400eb1f312d330a4532c58aa37404664595d76de0",
    "priceWei": "1000000000000000000",
    "sellerDepositWei": "200000000000000000",
    "sellerAddress": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
    "buyerAddress": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
    "bundleId": "550e8400-e29b-41d4-a716-446655440000",
    "dealId": null,
    "txHash": null,
    "contractAddress": null,
    "chainId": null,
    "createdAt": "2026-12-19T15:00:00.000Z",
    "updatedAt": "2026-12-19T15:00:00.000Z"
  }
  ```

---

### 2.4. `PATCH /api/listings/:id/deal`
Cập nhật thông tin liên kết Smart Contract sau khi Alice gọi `createDeal(...)` thành công on-chain.

- **Request Body (`UpdateListingDealRequest`):**
  ```json
  {
    "dealId": 0,
    "txHash": "0x1111111111111111111111111111111111111111111111111111111111111111",
    "contractAddress": "0x5FbDB2315678afecb367f032d93F642f64180aa3",
    "chainId": 31337
  }
  ```
- **Response `200 OK`:** Trả về `ListingDTO` đã cập nhật.

---

### 2.5. `GET /api/listings` & `GET /api/listings/:id`
Truy vấn danh sách hoặc chi tiết một listing. **Tuyệt đối không bao giờ trả về `encryptedChunks` hay `encryptedTree`.**

- **Query Parameters tùy chọn cho `GET /api/listings`:**
  - `buyerAddress` (hoặc `buyer`): lọc theo ví người mua (không phân biệt chữ hoa/thường)
  - `sellerAddress` (hoặc `seller`): lọc theo ví người bán
  - `bundleId`: lọc theo mã bundle
  - `dealId`: lọc theo số thứ tự deal on-chain
- **Response `200 OK`:**
  - `GET /api/listings` -> `ListingDTO[]` (sắp xếp mới nhất lên đầu)
  - `GET /api/listings/:id` -> `ListingDTO` (hoặc `404 LISTING_NOT_FOUND`)

---

### 2.6. `GET /api/auth/nonce?address=0x...`
Xin cấp chuỗi thách thức `nonce` ngẫu nhiên dùng 1 lần (TTL mặc định 5 phút) trước khi ký tải bản mã.

- **Response `200 OK` (`AuthNonceResponse`):**
  ```json
  {
    "nonce": "a3f1c8d90e2b4a7198c5d6e7f0123456",
    "expiresAt": "2026-12-19T15:05:00.000Z"
  }
  ```

---

### 2.7. `POST /api/bundles/:bundleId/download`
Tải `CiphertextBundle` với cơ chế bảo vệ chống nghe lén bằng chữ ký ví **EIP-191**.
Chỉ ví trùng khớp với `listing.buyerAddress` (Bob) hoặc `listing.sellerAddress` (Alice) mới được phép tải; bên thứ 3 (Eve) sẽ bị chặn với `HTTP 403 Forbidden`.

- **Mẫu thông điệp ký chuẩn (`buildDownloadAuthMessage` từ `@fairswap/shared`):**
  ```text
  FairSwap Download Auth
  Bundle: <bundleId>
  Address: <lowercase-0x-address>
  Nonce: <nonce>
  ```
- **Request Body (`DownloadBundleRequest`):**
  ```json
  {
    "address": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
    "signature": "0x...",
    "nonce": "a3f1c8d90e2b4a7198c5d6e7f0123456"
  }
  ```
- **Response `200 OK` (`DownloadBundleResponse`):**
  ```json
  {
    "bundleId": "550e8400-e29b-41d4-a716-446655440000",
    "bundle": {
      "version": 1,
      "fileSize": 43,
      "numChunks": 1,
      "treeDepth": 0,
      "encryptedChunks": ["0x..."],
      "encryptedTree": ["0x0000...", "0x..."]
    }
  }
  ```

---

## 3. Ví dụ code tích hợp cho Web Frontend (TV4)

```ts
import {
  buildDownloadAuthMessage,
  type Address,
  type AuthNonceResponse,
  type DownloadBundleResponse,
} from "@fairswap/shared";
import type { Signer } from "ethers";

export async function downloadBundleWithSigner(
  apiBaseUrl: string,
  bundleId: string,
  signer: Signer
): Promise<DownloadBundleResponse> {
  const address = (await signer.getAddress()) as Address;

  // Bước 1: Xin nonce một lần từ Relay Server
  const nonceRes = await fetch(
    `${apiBaseUrl}/api/auth/nonce?address=${encodeURIComponent(address)}`
  );
  if (!nonceRes.ok) {
    throw new Error(`Không lấy được nonce: HTTP ${nonceRes.status}`);
  }
  const { nonce } = (await nonceRes.json()) as AuthNonceResponse;

  // Bước 2: Ký thông điệp EIP-191 chuẩn hóa
  const message = buildDownloadAuthMessage(bundleId, address, nonce);
  const signature = await signer.signMessage(message);

  // Bước 3: Gửi chữ ký tải bản mã
  const downloadRes = await fetch(
    `${apiBaseUrl}/api/bundles/${encodeURIComponent(bundleId)}/download`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ address, signature, nonce }),
    }
  );

  if (!downloadRes.ok) {
    const errBody = await downloadRes.json().catch(() => null);
    throw new Error(
      errBody?.error ?? `Tải bản mã thất bại (HTTP ${downloadRes.status})`
    );
  }

  return (await downloadRes.json()) as DownloadBundleResponse;
}
```

---

## 4. Bảng mã lỗi HTTP chính

| HTTP Status | `code` | Trường hợp xảy ra |
| :---: | :--- | :--- |
| `400` | `VALIDATION_ERROR` / `INVALID_ID_FORMAT` / `INVALID_JSON` | Dữ liệu đầu vào sai schema, sai kích thước cây Merkle hoặc chứa ký tự path traversal |
| `400` | `BUNDLE_FILESIZE_MISMATCH` | `fileSize` khai báo trong listing khác `bundle.fileSize` đã upload |
| `401` | `INVALID_NONCE` / `NONCE_EXPIRED` / `NONCE_ADDRESS_MISMATCH` | Nonce không tồn tại, đã dùng rồi (replay) hoặc quá hạn 5 phút |
| `401` | `INVALID_SIGNATURE` | Chữ ký EIP-191 giả mạo hoặc không khớp thông điệp/địa chỉ ví |
| `403` | `FORBIDDEN_DOWNLOAD` | Ví gọi API không phải là `buyerAddress` hoặc `sellerAddress` của giao dịch (ví dụ: Eve) |
| `404` | `BUNDLE_NOT_FOUND` / `LISTING_NOT_FOUND` | Không tìm thấy bundle hoặc listing theo ID |
| `409` | `BUNDLE_ALREADY_LISTED` | `bundleId` đã được gắn với một listing khác trước đó |
| `413` | `PAYLOAD_TOO_LARGE` | Kích thước gói JSON upload vượt quá `MAX_BUNDLE_SIZE_MB` |

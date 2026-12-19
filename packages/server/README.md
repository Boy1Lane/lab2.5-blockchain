# `packages/server/` — Off-chain Ciphertext Relay Server (Thành viên 3)

Dịch vụ REST API chuyển tiếp bản mã (`CiphertextBundle`), quản lý danh mục rao bán tệp tin số (`Marketplace Listings`), và bảo vệ quyền tải bản mã chống nghe lén bằng chữ ký ví **EIP-191 + Nonce chống phát lại**.

## Cấu trúc thư mục

- `src/index.ts`: Khởi tạo Express app (`helmet`, `cors`, giới hạn JSON payload, error handler chuẩn hóa) và lắng nghe cổng `3001`.
- `src/routes.ts`: Định tuyến toàn bộ REST API (`/api/bundles`, `/api/listings`, `/api/auth/nonce`, `/api/bundles/:bundleId/download`).
- `src/auth.ts`: Quản lý thách thức Nonce có TTL = 5 phút (dùng 1 lần), xác minh chữ ký EIP-191 (`ethers.verifyMessage`), và hỗ trợ tùy chọn đối chiếu trạng thái Deal on-chain (`RpcOnChainDealVerifier`).
- `src/storage.ts`: Lưu trữ tệp cục bộ không cần cài đặt DB ngoài (`./storage/bundles/<bundleId>.json` & `./storage/db.json`) với cơ chế ghi nguyên tử (temp file + rename), khóa tuần tự chống race condition, và chống path traversal.
- `src/validation.ts`: Kiểm tra chặt chẽ kiểu dữ liệu đầu vào bằng `zod` theo đúng đặc tả `packages/shared/SPEC.md` và `packages/shared/api-types.ts`.
- `test/server.test.ts`: Bộ kiểm thử tích hợp tự động bằng Vitest + Supertest.
- `API.md`: Tài liệu chi tiết kèm ví dụ JSON và đoạn mã tích hợp cho Web Frontend.

## Lệnh chạy nhanh

Từ thư mục gốc của Monorepo:

```bash
# Chạy server ở chế độ phát triển (tự động reload tại http://localhost:3001)
npm --workspace=@fairswap/server run dev

# Chạy kiểm tra kiểu TypeScript
npm --workspace=@fairswap/server run typecheck

# Chạy toàn bộ bộ kiểm thử tích hợp
npm run test:server
```

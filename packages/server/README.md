# `packages/server/` — Thành viên 3 (Backend & Off-chain Delivery Engineer)

- **Nhánh Git:** `feat/server`
- **Đầu vào đóng băng:** `../shared/api-types.ts`, `../shared/SPEC.md`

## Việc cần làm
1. Dựng REST API bằng Express + TypeScript (`tsx`), `cors`, `helmet`, `zod`.
2. Lưu `CiphertextBundle` ra `./storage/bundles/<bundleId>.json` và metadata listing ra `./storage/db.json` (không cần cài DB ngoài).
3. Hiện thực routes theo đúng DTO trong `../shared/api-types.ts`:
   - `POST /api/bundles`
   - `POST /api/listings`, `PATCH /api/listings/:id/deal`, `GET /api/listings`, `GET /api/listings/:id` (tuyệt đối không lộ ciphertext)
   - `GET /api/auth/nonce` & `POST /api/bundles/:bundleId/download` (xác thực chữ ký `ethers.verifyMessage` theo chuẩn `buildDownloadAuthMessage` để chặn Eve tải bản mã).
4. Viết integration tests (Vitest + Supertest) và `API.md`.

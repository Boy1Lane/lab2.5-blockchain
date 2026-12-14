# Hệ thống Mua Bán Tệp Tin Số (FairSwap + Seller Bond)

Hệ thống trao đổi công bằng tệp tin số (digital files) thanh toán bằng tiền số trên EVM (Ethereum / Hardhat), đảm bảo 5 tính chất: **Tính đúng đắn**, **Tính bảo mật**, **Tính công bằng**, **Khả năng hoàn trả**, và **Khả năng chống gian lận**.

Xem kế hoạch phân công chi tiết trong [`job_lists.txt`](./job_lists.txt) và đặc tả giao thức đã đóng băng trong [`packages/shared/SPEC.md`](./packages/shared/SPEC.md).

---

## 1. Yêu cầu cài đặt tối thiểu

Chỉ cần cài **2 công cụ** (hỗ trợ Windows, macOS, Linux):
1. **Node.js v20 LTS** (kèm `npm`)
2. **Git**

Không cần Docker, không cần Rust/Circom, không cần cài database ngoài.

---

## 2. Cấu trúc Monorepo & Phân chia 5 thành viên

| Thành viên | Vai trò | Thư mục sở hữu | Nhánh Git |
| :--- | :--- | :--- | :--- |
| **Chung (Ngày 1)** | Đặc tả & Giao diện đóng băng | `packages/shared/` | `main` (read-only sau Pha 0) |
| **Thành viên 1** | Smart Contract Engineer | `packages/contracts/` | `feat/contracts` |
| **Thành viên 2** | Cryptography & Core SDK | `packages/crypto/` | `feat/crypto` |
| **Thành viên 3** | Backend & Relay Server (EIP-191) | `packages/server/` | `feat/server` |
| **Thành viên 4** | Frontend Web DApp & Cheat Panel | `packages/web/` | `feat/web` |
| **Thành viên 5** | QA E2E Tests, DevOps & Báo cáo | `packages/e2e-tests/`, `docs/` | `feat/e2e-docs` |

---

## 3. Hướng dẫn cho từng thành viên sau khi clone repo

```bash
# 1. Cài đặt toàn bộ dependencies dùng chung tại thư mục gốc
npm install

# 2. Kiểm tra bộ đặc tả & Golden Test Vectors ở packages/shared/
npm run verify:shared

# 3. Chuyển sang nhánh làm việc riêng của bạn (ví dụ TV1)
git checkout feat/contracts
```

### Quy tắc Git chống xung đột
- **Không** commit trực tiếp lên `main`.
- Chỉ chỉnh sửa file trong thư mục `packages/` được giao cho mình (hoặc `docs/` đối với TV5).
- **Không** tự ý sửa các file trong `packages/shared/` khi chưa được cả nhóm đồng ý.
- Khi hoàn thành, tạo Pull Request từ nhánh `feat/*` vào `main`.

---

## 4. Các lệnh chính (tại thư mục gốc)

- `npm run verify:shared` : Kiểm tra TypeScript và xác minh 5 Golden Test Vectors trong `packages/shared/`.
- `npm run format` / `npm run format:check` : Format hoặc kiểm tra format code (Prettier).
- `npm run lint` : Kiểm tra lỗi code TypeScript/JavaScript (ESLint).
- `npm run typecheck` : Chạy kiểm tra kiểu trên các workspace có cấu hình `typecheck`.
- `npm run chain` : Khởi động Hardhat local node (sau khi TV1 hoàn thành `packages/contracts`).
- `npm run deploy:local` : Deploy Smart Contract lên local node.
- `npm run dev` : Chạy song song Relay Server + Web Frontend.
- `npm run test:all` : Chạy kiểm thử toàn hệ thống.

> **Lưu ý về Git Hook & CI:** Sau khi chạy `npm install`, Husky tự động kích hoạt hook `pre-commit` để tự format/lint các file đang staged (`lint-staged`), chặn commit nhầm file `.env`, và cảnh báo nếu commit lên `main` hoặc sửa `packages/shared/`. GitHub Actions CI sẽ chạy tự động trên mỗi PR vào `main`.

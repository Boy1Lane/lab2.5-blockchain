# `packages/web/` — Thành viên 4 (Frontend & Demo UX Engineer)

- **Nhánh Git:** `feat/web`
- **Đầu vào đóng băng:** `../shared/IFairSwapEscrow.sol`, `../shared/api-types.ts`, `../shared/SPEC.md`

## Việc cần làm
1. Khởi tạo Vite + React 18 + TypeScript + Tailwind CSS + `ethers` v6.
2. Làm việc song song ngay từ Ngày 2 bằng lớp Mock Adapters trong `src/services/mocks/` (bật/tắt qua `VITE_USE_MOCK`).
3. Xây dựng WalletProvider hỗ trợ chuyển đổi tức thì Alice / Bob / Eve trên Hardhat Local và kết nối MetaMask cho Sepolia.
4. Xây dựng Seller Portal (Alice), Buyer Portal (Bob), Timeline 6 trạng thái + đồng hồ đếm ngược, và Cheat Simulator Panel để demo trực quan.

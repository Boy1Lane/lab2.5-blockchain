# `packages/contracts/` — Thành viên 1 (Smart Contract Engineer)

- **Nhánh Git:** `feat/contracts`
- **Đầu vào đóng băng:** `../shared/SPEC.md`, `../shared/IFairSwapEscrow.sol`, `../shared/test-vectors.json`

## Việc cần làm
1. Khởi tạo Hardhat + TypeScript (`@nomicfoundation/hardhat-toolbox`, `hardhat-gas-reporter`, TypeChain) với Solidity `0.8.24`.
2. Hiện thực `contracts/FairSwapEscrow.sol` triển khai đầy đủ `IFairSwapEscrow`:
   - Vòng đời Escrow + Seller Bond (`createDeal`, `fundDeal`, `revealKey`, `confirmDelivery`, `claimPayment`, `cancelExpiredDeal`, `refundAfterRevealTimeout`).
   - Giải mã cục bộ & `verifyPositionalMerkleProof` (KHÔNG dùng sorted-pair OpenZeppelin).
   - 3 hàm Fraud Proof `O(log N)`: `disputeRoot`, `disputeInternalNode`, `disputeLeaf`.
3. Viết `scripts/deploy.ts` (hỗ trợ `localhost` và `sepolia`).
4. Viết unit test đối chiếu 100% với `../shared/test-vectors.json` và xuất `gas-report.txt`.

## Chạy và bàn giao

- `npm run test:contracts`: biên dịch và chạy unit test.
- `npm --workspace=@fairswap/contracts run test:gas`: chạy unit test và xuất `packages/contracts/gas-report.txt` cho TV5. Tệp báo cáo là kết quả sinh tự động và được `.gitignore` loại khỏi commit.
- `npm run chain` rồi `npm run deploy:local`: triển khai trên Hardhat local; địa chỉ và ABI được ghi vào `packages/contracts/deployments/localhost.json`.
- `npm --workspace=@fairswap/contracts run deploy:sepolia`: triển khai Sepolia khi `.env` tại gốc có `SEPOLIA_RPC_URL` và `DEPLOYER_PRIVATE_KEY`.

## Rút tiền khi ví nhận từ chối ETH

Các hàm hoàn tất, hủy và hoàn tiền chuyển ETH ngay nếu địa chỉ nhận chấp nhận. Nếu chuyển thất bại, số tiền được ghi vào `pendingWithdrawals(payee)` và phát `PayoutDeferred`. Chính `payee` gọi `withdrawDeferred(recipient)` để rút toàn bộ khoản chờ sang một địa chỉ nhận ETH; rút thành công phát `DeferredPayoutWithdrawn`. Khi dùng ví contract, ví đó phải hỗ trợ gọi hàm này. Chỉ dấu `DealCompleted`/`DealRefunded`/`DealCancelled` xác nhận quyền nhận tiền; kiểm tra thêm `PayoutDeferred` để biết tiền đang chờ rút.

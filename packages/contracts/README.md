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

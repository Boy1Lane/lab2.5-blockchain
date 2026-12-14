# `packages/e2e-tests/` — Thành viên 5 (QA / Security Testing Lead)

- **Nhánh Git:** `feat/e2e-docs`
- **Đầu vào đóng băng:** `../shared/SPEC.md`, `../shared/IFairSwapEscrow.sol`, `../shared/test-vectors.json`

## Việc cần làm
Viết bộ 14 kịch bản kiểm thử E2E tự động (Mocha/Chai + Hardhat Network Helpers `time.increase()` + Express Server):
1. **Nhóm Thành công (TC-01 -> TC-03):** File nhỏ $N=1$, file lớn nhiều chunk $N=32$, Bob im lặng sau khi nhận file (`claimPayment` sau `tDispute`).
2. **Nhóm Gian lận (TC-04 -> TC-11):** `disputeLeaf` (sửa byte / sai độ dài), `disputeInternalNode`, `disputeRoot`, `revealKey` sai khóa, Eve nghe lén (HTTP 403), Bob gửi Fraud Proof giả (phải revert), nạp thiếu ETH.
3. **Nhóm Hết thời hạn & Ranh giới (TC-12 -> TC-14):** Quá hạn `tAccept`, quá hạn `tReveal`, kiểm thử biên `t - 1s` (revert) và `t + 1s` (pass).

# `packages/crypto/` — Thành viên 2 (Cryptography & Core SDK Engineer)

- **Nhánh Git:** `feat/crypto`
- **Đầu vào đóng băng:** `../shared/SPEC.md`, `../shared/api-types.ts`, `../shared/test-vectors.json`

## Việc cần làm
1. Cài `@noble/hashes` (hoặc Web Crypto / Node `crypto`), `ethers`, `vitest`. Đảm bảo code chạy thuần Universal TypeScript (chạy được trên cả Node.js và Vite Browser).
2. Cài đặt `src/merkle.ts` (SHA-256 Merkle Tree + `computeValidityHash` = lõi hàm `V(m)`, Positional Keccak-256 Merkle Tree).
3. Cài đặt `src/cipher.ts` (XOR-Keccak256 tách miền `0x01` / `0x02`).
4. Cài đặt `src/alice.ts` (`prepareDealBundle`, `tamperBundleForSimulation` cho Cheat Simulator) và `src/bob.ts` (`verifyCipherBundle`, `decryptAndVerify` tự sinh proof `ROOT`/`INTERNAL`/`LEAF`).
5. Viết test Vitest đối chiếu khớp 100% với `../shared/test-vectors.json`.

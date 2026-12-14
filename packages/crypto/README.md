# `@fairswap/crypto` — FairSwap Core SDK & Hàm $V(m)$ (Thành viên 2)

Thư viện TypeScript thuần (**Universal JS**: chạy đồng nhất trên cả Node.js 20+ và trình duyệt Vite) hiện thực toàn bộ đặc tả mật mã học trong [`../shared/SPEC.md`](../shared/SPEC.md).

## 1. Cấu trúc module (`src/`)

- `src/types.ts`: Hằng số (`CHUNK_SIZE = 1024`, `DOMAIN_NODE = 0x01`, `DOMAIN_CHUNK = 0x02`, `SHA256_EMPTY`) và các kiểu dữ liệu SDK.
- `src/merkle.ts`:
  - `computeTreeDimensions`, `expectedChunkLen`, `splitIntoChunks` (không đệm byte rác).
  - `buildSha256MerkleTree`, `computeValidityHash` (lõi hàm $V(m)$, với tệp $\le 1024$ bytes bằng chính xác `SHA256(m)`), `verifyValidity`.
  - Positional Keccak-256 Merkle Tree: `buildPositionalMerkleTree`, `getPositionalProof`, `verifyPositionalProof`.
- `src/cipher.ts`:
  - `generateSessionKey`, `generateSessionKeyHex`, `computeKeyHash`.
  - Mã hóa/giải mã dòng XOR-Keccak256 tách miền: `encryptNode` / `decryptNode` (`0x01`), `encryptChunk` / `decryptChunk` (`0x02`).
- `src/alice.ts`:
  - `prepareDealBundle(fileBytes, customKey?)` -> trả về `bundle`, `expectedFileRoot`, `chunksCipherRoot`, `treeCipherRoot`, `keyHash`, `sessionKey`.
  - `serializeBundle`, `deserializeBundle`.
  - `tamperBundleForSimulation(bundle, fileBytes, key, mode, options?)` tạo dữ liệu gian lận `"BAD_LEAF"`, `"BAD_INTERNAL"`, `"BAD_ROOT"` cho Cheat Simulator.
- `src/bob.ts`:
  - `verifyCipherBundle(...)` chạy trước `fundDeal` để kiểm tra bản mã khớp cam kết on-chain.
  - `decryptAndVerify(bundle, key, expectedFileRoot, fileSize)` giải mã và tự động trích xuất Fraud Proof (`ROOT` / `INTERNAL` / `LEAF`) khi phát hiện gian lận.
  - `buildFakeRootProof`, `buildFakeInternalProof`, `buildFakeLeafProof` phục vụ kiểm thử Bob gian lận.

## 2. Lệnh build & kiểm thử

```bash
# Biên dịch ra ESM + TypeScript declarations (dist/)
npm --workspace=@fairswap/crypto run build

# Kiểm tra kiểu TypeScript
npm --workspace=@fairswap/crypto run typecheck

# Chạy bộ unit test Vitest (đối chiếu Golden Test Vectors)
npm run test:crypto
```

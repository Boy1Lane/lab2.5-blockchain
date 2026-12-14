# Đặc tả Kỹ thuật Đóng băng — Giao thức FairSwap + Seller Bond (`packages/shared/SPEC.md`)

Tài liệu này là **hợp đồng kỹ thuật (frozen specification)** dùng chung cho cả 5 thành viên (Solidity Smart Contract, TypeScript Crypto SDK, Relay Server, Web Frontend, và E2E Tests). Mọi cài đặt trên Solidity và TypeScript **PHẢI trùng khớp 100% từng bit** theo các quy ước dưới đây.

---

## 1. Hằng số hệ thống

- `CHUNK_SIZE = 1024` (bytes)
- `DOMAIN_NODE = uint8(0x01)` (tách miền mã hóa cho nút cây Merkle)
- `DOMAIN_CHUNK = uint8(0x02)` (tách miền mã hóa cho khối dữ liệu của chunk)
- `SHA256_EMPTY = 0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`

---

## 2. Hàm kiểm tra tính hợp lệ $V(m)$ & Quy ước chia Chunk không đệm rác

Giả sử tệp $m$ có kích thước `fileSize` bytes (`fileSize > 0`).

1. **Số lượng chunk và độ sâu cây:**
   - `numChunks` ($N$) là lũy thừa của $2$ nhỏ nhất sao cho $N \times 1024 \ge \text{fileSize}$, với $N = 2^h$ và `treeDepth` $= h \ge 0$.
   - Với `fileSize <= 1024`: $N = 1, h = 0$.
2. **Độ dài tất định của chunk thứ $i$ ($0 \le i < N$):**
   ```text
   start = i * 1024
   if start >= fileSize:
       expectedChunkLen(fileSize, i) = 0
   else if fileSize - start >= 1024:
       expectedChunkLen(fileSize, i) = 1024
   else:
       expectedChunkLen(fileSize, i) = fileSize - start
   ```
   - Quy ước này đảm bảo **không đệm byte rác** vào tệp gốc. Các chunk phụ để tròn lũy thừa 2 có độ dài đúng `0` bytes.
3. **Cây SHA-256 Merkle (`x[0 .. 2N-1]`):**
   - Dùng mảng 1-based gồm $2N$ phần tử `bytes32`:
     - `x[0] = 0x0000000000000000000000000000000000000000000000000000000000000000` (`bytes32(0)`, không dùng).
     - Lá ($0 \le i < N$): `x[N + i] = sha256(chunk_i)`. Nếu `chunk_i` dài 0 byte thì `x[N + i] = SHA256_EMPTY`.
     - Nút trong ($j = N - 1$ lùi về $1$): `x[j] = sha256(abi.encodePacked(x[2*j], x[2*j + 1]))` (nối trực tiếp 32 bytes con trái + 32 bytes con phải thành 64 bytes rồi băm SHA-256).
   - Giá trị gốc của tệp là `x[1]`.
   - **Điều kiện hợp lệ $V(m) = 1$:** Tệp giải mã có tổng độ dài khớp `fileSize`, mỗi chunk khớp `expectedChunkLen(fileSize, i)`, và gốc cây `x[1] == expectedFileRoot` ($d$).
   - **Trường hợp đặc biệt ($N = 1$, tệp $\le 1024$ bytes):** `x[1] = sha256(chunk_0) = sha256(m)`, suy biến chính xác thành $V(m) = (\text{SHA256}(m) == d)$.

---

## 3. Mã hóa dòng đối xứng XOR-Keccak256 tách miền

Khóa phiên bí mật $k$ có độ dài cố định `32 bytes` (`bytes32`).
Cam kết khóa on-chain: `keyHash = keccak256(abi.encodePacked(k))`.

1. **Mã hóa / Giải mã nút cây Merkle $j \in [1, 2N - 1]$:**
   ```solidity
   maskNode = keccak256(abi.encodePacked(k, uint8(0x01), uint256(j)));
   e[j] = x[j] ^ maskNode;
   ```
   - Phần tử `e[0]` giữ nguyên `bytes32(0)` (không mã hóa) để toàn mảng `e` có đúng $2N$ lá (lũy thừa của 2).

2. **Mã hóa / Giải mã chunk dữ liệu $i \in [0, N - 1]$:**
   - Với `chunk_i` có độ dài `L` bytes:
     - Nếu `L == 0`: bản mã `c_i` là mảng rỗng `0x` (0 byte).
     - Với từng chỉ số khối 32 bytes $b = 0, 1, \dots, \lceil L / 32 \rceil - 1$:
       ```solidity
       maskBlock = keccak256(abi.encodePacked(k, uint8(0x02), uint256(i), uint256(b)));
       ```
       Byte ở vị trí `pos` ($32b \le \text{pos} < \min(32b + 32, L)$) được XOR:
       `c_i[pos] = chunk_i[pos] ^ maskBlock[pos % 32]`.

---

## 4. Cam kết Bản mã & Positional Merkle Proof (Keccak-256)

> **CẢNH BÁO BẢO MẬT QUAN TRỌNG:**
> **TUYỆT ĐỐI KHÔNG** dùng hàm `MerkleProof.verify` (sorted-pair) mặc định của OpenZeppelin vì sorted-pair không khóa vị trí `index`, kẻ gian có thể tráo đổi thứ tự lá hoặc chỉ mục nút. Bắt buộc dùng **Positional Merkle Proof**.

1. **Hai cây cam kết bản mã (dùng Keccak-256):**
   - `chunksCipherRoot`: Xây trên $N$ lá là `keccak256(c_0), keccak256(c_1), ..., keccak256(c_{N-1})`.
     - Độ sâu cần kiểm chứng: `depth = treeDepth` ($= h$).
     - Khi $N = 1$ ($h = 0$): `chunksCipherRoot = keccak256(c_0)`, proof rỗng `[]`.
   - `treeCipherRoot`: Xây trên $2N$ lá là trực tiếp các `bytes32`: `e[0], e[1], ..., e[2N-1]` (**không** băm lại lá `e[j]` trước khi ghép cặp tầng 0).
     - Độ sâu cần kiểm chứng: `depth = treeDepth + 1` ($= h + 1$).
     - Ví dụ $N = 1$: 2 lá là `e[0]` và `e[1]`, `treeCipherRoot = keccak256(abi.encodePacked(e[0], e[1]))`, `depth = 1`.
2. **Thuật toán kiểm chứng `verifyPositionalMerkleProof(root, leaf, index, proof, depth)`:**
   ```solidity
   if (proof.length != depth) return false;
   bytes32 computed = leaf;
   uint256 idx = index;
   for (uint256 level = 0; level < depth; level++) {
       bytes32 sibling = proof[level];
       if ((idx & 1) == 0) {
           computed = keccak256(abi.encodePacked(computed, sibling));
       } else {
           computed = keccak256(abi.encodePacked(sibling, computed));
       }
       idx >>= 1;
   }
   return idx == 0 && computed == root;
   ```
   - Điều kiện `idx == 0` sau vòng lặp đảm bảo $0 \le \text{index} < 2^{\text{depth}}$.

---

## 5. Ba hàm Fraud Proof On-chain ($O(\log N)$)

Chỉ hợp lệ khi Deal đang ở trạng thái `KEY_REVEALED`, người gọi là `buyer`, và `block.timestamp <= tDispute`. Nếu kiểm chứng phát hiện gian lận, chuyển trạng thái sang `REFUNDED` và chuyển toàn bộ `price + sellerDeposit` cho `buyer`. Nếu KHÔNG có mâu thuẫn, lệnh **PHẢI revert**.

1. `disputeRoot(dealId, cipherRootNode, treeProof)`:
   - Xác minh `cipherRootNode` tại `index = 1` của `treeCipherRoot` với `depth = treeDepth + 1`.
   - Giải mã `x1 = decryptTreeNode(revealedKey, 1, cipherRootNode)`.
   - Hợp lệ để phạt khi: `x1 != expectedFileRoot`.
2. `disputeInternalNode(dealId, parentIndex, cipherNodes, parentProof, leftProof, rightProof)`:
   - Ràng buộc: `1 <= parentIndex < numChunks`.
   - Quy ước thứ tự cố định của `cipherNodes[3]`:
     - `cipherNodes[0]` = `cipherParent` (tại `parentIndex` của `treeCipherRoot`)
     - `cipherNodes[1]` = `cipherLeft` (tại `2 * parentIndex` của `treeCipherRoot`)
     - `cipherNodes[2]` = `cipherRight` (tại `2 * parentIndex + 1` của `treeCipherRoot`)
   - Xác minh cả 3 positional proof với `depth = treeDepth + 1`.
   - Giải mã `xp`, `xl`, `xr`.
   - Hợp lệ để phạt khi: `sha256(abi.encodePacked(xl, xr)) != xp`.
3. `disputeLeaf(dealId, chunkIndex, cipherChunk, cipherLeafNode, chunkProof, treeProof)`:
   - Ràng buộc: `0 <= chunkIndex < numChunks`.
   - Xác minh `keccak256(cipherChunk)` tại `index = chunkIndex` của `chunksCipherRoot` (`depth = treeDepth`).
   - Xác minh `cipherLeafNode` tại `index = numChunks + chunkIndex` của `treeCipherRoot` (`depth = treeDepth + 1`).
   - Giải mã `m_i = decryptChunk(revealedKey, chunkIndex, cipherChunk)` và `x_leaf = decryptTreeNode(revealedKey, numChunks + chunkIndex, cipherLeafNode)`.
   - Hợp lệ để phạt khi: `m_i.length != expectedChunkLen(fileSize, chunkIndex)` **HOẶC** `sha256(m_i) != x_leaf`.

---

## 6. Máy trạng thái, Ràng buộc Thời gian & Chuẩn Xác thực EIP-191

### 6.1. Máy trạng thái (`DealState`)
- `CREATED (0)` -> `FUNDED (1)` via `fundDeal` (`buyer`, `msg.value == price`, `block.timestamp <= tAccept`)
- `CREATED (0)` -> `CANCELLED (5)` via `cancelExpiredDeal` (`seller`, `block.timestamp > tAccept`)
- `FUNDED (1)` -> `KEY_REVEALED (2)` via `revealKey` (`seller`, `keccak256(k) == keyHash`, `block.timestamp <= tReveal`)
- `FUNDED (1)` -> `REFUNDED (4)` via `refundAfterRevealTimeout` (`buyer`, `block.timestamp > tReveal`, nhận `price + sellerDeposit`)
- `KEY_REVEALED (2)` -> `COMPLETED (3)` via `confirmDelivery` (`buyer`, bất kỳ lúc nào khi đang `KEY_REVEALED`) hoặc `claimPayment` (`seller`, `block.timestamp > tDispute`)
- `KEY_REVEALED (2)` -> `REFUNDED (4)` via `disputeRoot` / `disputeInternalNode` / `disputeLeaf` (`buyer`, `block.timestamp <= tDispute`)

Ràng buộc khi tạo Deal: `block.timestamp < tAccept < tReveal < tDispute`, `price > 0`, `msg.value > 0` (`sellerDeposit`), `buyer != address(0)`, `buyer != seller`, `fileSize > 0`.

### 6.2. Thông điệp xác thực tải bản mã Off-chain (EIP-191)
Để chống bên thứ 3 (Eve) tải bản mã rồi đọc trộm khóa `k` khi `k` lộ on-chain, người mua ký chuỗi chính xác theo mẫu (địa chỉ viết thường `address.toLowerCase()`):
```text
FairSwap Download Auth
Bundle: <bundleId>
Address: <lowercase-0x-address>
Nonce: <nonce>
```

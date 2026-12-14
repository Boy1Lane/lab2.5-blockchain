import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ZeroHash, getBytes, hexlify, keccak256 } from "ethers";
import { describe, expect, it } from "vitest";
import {
  FraudType as SharedFraudType,
  type CiphertextBundle as SharedCiphertextBundle,
  type GoldenTestVectorsFile,
  type InternalDisputeProof as SharedInternalDisputeProof,
  type LeafDisputeProof as SharedLeafDisputeProof,
  type RootDisputeProof as SharedRootDisputeProof,
} from "../../shared/api-types.js";
import testVectorsRaw from "../../shared/test-vectors.json";
import {
  CHUNK_SIZE,
  FraudType,
  SHA256_EMPTY,
  buildFakeInternalProof,
  buildFakeLeafProof,
  buildFakeRootProof,
  buildPositionalMerkleTree,
  buildSha256MerkleTree,
  computeChunkMaskBlock,
  computeKeyHash,
  computeNodeMask,
  computeTreeDimensions,
  computeValidityHash,
  decryptAndVerify,
  decryptChunk,
  decryptNode,
  deserializeBundle,
  encryptChunk,
  encryptNode,
  expectedChunkLen,
  generateSessionKey,
  getPositionalProof,
  prepareDealBundle,
  serializeBundle,
  sha256Hex,
  splitIntoChunks,
  tamperBundleForSimulation,
  verifyCipherBundle,
  verifyPositionalProof,
  verifyValidity,
  type HexString,
} from "../src/index.js";

const testVectors = testVectorsRaw as GoldenTestVectorsFile;

function fromBase64(b64: string): Uint8Array {
  return new Uint8Array(Buffer.from(b64, "base64"));
}

function makePatternBytes(length: number, seed = 17): Uint8Array {
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) {
    out[i] = (i * 31 + seed) & 0xff;
  }
  return out;
}

describe("1. Golden Test Vectors bit-for-bit parity", () => {
  it("contains all 5 expected frozen vectors", () => {
    expect(testVectors.chunkSize).toBe(CHUNK_SIZE);
    expect(testVectors.vectors.map((v) => v.id)).toEqual([
      "small_file_n1",
      "multi_chunk_n8",
      "fraud_leaf_n8",
      "fraud_internal_n8",
      "fraud_root_n8",
    ]);
  });

  it("matches valid vectors (small_file_n1 and multi_chunk_n8) bit-for-bit", () => {
    const validVectors = testVectors.vectors.filter((v) => v.expectedValid);
    expect(validVectors).toHaveLength(2);

    for (const v of validVectors) {
      const fileBytes = fromBase64(v.fileBase64);
      const prepared = prepareDealBundle(fileBytes, v.sessionKey);

      expect(prepared.fileSize).toBe(v.fileSize);
      expect(prepared.numChunks).toBe(v.numChunks);
      expect(prepared.treeDepth).toBe(v.treeDepth);
      expect(prepared.expectedFileRoot).toBe(v.expectedFileRoot);
      expect(prepared.keyHash).toBe(v.keyHash);
      expect(prepared.chunksCipherRoot).toBe(v.chunksCipherRoot);
      expect(prepared.treeCipherRoot).toBe(v.treeCipherRoot);
      expect(prepared.bundle).toEqual(v.bundle);

      const bundleCheck = verifyCipherBundle(
        v.bundle,
        v.chunksCipherRoot,
        v.treeCipherRoot,
        v.numChunks,
        v.fileSize
      );
      expect(bundleCheck.valid).toBe(true);

      const decrypted = decryptAndVerify(
        v.bundle,
        v.sessionKey,
        v.expectedFileRoot,
        v.fileSize
      );
      expect(decrypted.valid).toBe(true);
      if (decrypted.valid) {
        expect(decrypted.fileBytes).toEqual(fileBytes);
      }
    }
  });

  it("reproduces and detects fraud_leaf_n8 identically to test-vectors.json", () => {
    const v = testVectors.vectors.find((vec) => vec.id === "fraud_leaf_n8")!;
    const fileBytes = fromBase64(v.fileBase64);

    // Kiểm chứng tamperBundleForSimulation với chunkIndex = 3 tạo ra đúng bản mã gian lận của vector
    const tampered = tamperBundleForSimulation(
      null,
      fileBytes,
      v.sessionKey,
      "BAD_LEAF",
      { chunkIndex: 3 }
    );
    expect(tampered.chunksCipherRoot).toBe(v.chunksCipherRoot);
    expect(tampered.treeCipherRoot).toBe(v.treeCipherRoot);
    expect(tampered.bundle).toEqual(v.bundle);

    const bundleCheck = verifyCipherBundle(
      v.bundle,
      v.chunksCipherRoot,
      v.treeCipherRoot,
      v.numChunks,
      v.fileSize
    );
    expect(bundleCheck.valid).toBe(true);

    const res = decryptAndVerify(
      v.bundle,
      v.sessionKey,
      v.expectedFileRoot,
      v.fileSize
    );
    expect(res.valid).toBe(false);
    if (!res.valid) {
      expect(res.proof.fraudType).toBe(FraudType.LEAF);
      expect(res.proof.fraudType).toBe(SharedFraudType.LEAF);
      if (res.proof.fraudType === "LEAF") {
        const expected = v.fraudCase!.leafDispute!;
        expect(res.proof.leafProof.chunkIndex).toBe(expected.chunkIndex);
        expect(res.proof.leafProof.cipherChunk).toBe(expected.cipherChunk);
        expect(res.proof.leafProof.cipherLeafNode).toBe(expected.cipherLeafNode);
        expect(res.proof.leafProof.chunkProof).toEqual(expected.chunkProof);
        expect(res.proof.leafProof.treeProof).toEqual(expected.treeProof);

        expect(
          verifyPositionalProof(
            v.chunksCipherRoot,
            keccak256(getBytes(res.proof.leafProof.cipherChunk)) as HexString,
            res.proof.leafProof.chunkIndex,
            res.proof.leafProof.chunkProof,
            v.treeDepth
          )
        ).toBe(true);
        expect(
          verifyPositionalProof(
            v.treeCipherRoot,
            res.proof.leafProof.cipherLeafNode,
            v.numChunks + res.proof.leafProof.chunkIndex,
            res.proof.leafProof.treeProof,
            v.treeDepth + 1
          )
        ).toBe(true);
      }
    }
  });

  it("detects fraud_internal_n8 identically to test-vectors.json", () => {
    const v = testVectors.vectors.find((vec) => vec.id === "fraud_internal_n8")!;
    const bundleCheck = verifyCipherBundle(
      v.bundle,
      v.chunksCipherRoot,
      v.treeCipherRoot,
      v.numChunks,
      v.fileSize
    );
    expect(bundleCheck.valid).toBe(true);

    const res = decryptAndVerify(
      v.bundle,
      v.sessionKey,
      v.expectedFileRoot,
      v.fileSize
    );
    expect(res.valid).toBe(false);
    if (!res.valid) {
      expect(res.proof.fraudType).toBe(FraudType.INTERNAL);
      expect(res.proof.fraudType).toBe(SharedFraudType.INTERNAL);
      if (res.proof.fraudType === "INTERNAL") {
        const expected = v.fraudCase!.internalDispute!;
        expect(res.proof.internalProof.parentIndex).toBe(expected.parentIndex);
        expect(res.proof.internalProof.cipherNodes).toEqual(expected.cipherNodes);
        expect(res.proof.internalProof.parentProof).toEqual(expected.parentProof);
        expect(res.proof.internalProof.leftProof).toEqual(expected.leftProof);
        expect(res.proof.internalProof.rightProof).toEqual(expected.rightProof);

        const p = res.proof.internalProof.parentIndex;
        expect(
          verifyPositionalProof(
            v.treeCipherRoot,
            res.proof.internalProof.cipherNodes[0],
            p,
            res.proof.internalProof.parentProof,
            v.treeDepth + 1
          )
        ).toBe(true);
        expect(
          verifyPositionalProof(
            v.treeCipherRoot,
            res.proof.internalProof.cipherNodes[1],
            2 * p,
            res.proof.internalProof.leftProof,
            v.treeDepth + 1
          )
        ).toBe(true);
        expect(
          verifyPositionalProof(
            v.treeCipherRoot,
            res.proof.internalProof.cipherNodes[2],
            2 * p + 1,
            res.proof.internalProof.rightProof,
            v.treeDepth + 1
          )
        ).toBe(true);
      }
    }
  });

  it("detects fraud_root_n8 identically to test-vectors.json", () => {
    const v = testVectors.vectors.find((vec) => vec.id === "fraud_root_n8")!;
    const res = decryptAndVerify(
      v.bundle,
      v.sessionKey,
      v.expectedFileRoot,
      v.fileSize
    );
    expect(res.valid).toBe(false);
    if (!res.valid) {
      expect(res.proof.fraudType).toBe(FraudType.ROOT);
      expect(res.proof.fraudType).toBe(SharedFraudType.ROOT);
      if (res.proof.fraudType === "ROOT") {
        const expected = v.fraudCase!.rootDispute!;
        expect(res.proof.rootProof.cipherRootNode).toBe(expected.cipherRootNode);
        expect(res.proof.rootProof.treeProof).toEqual(expected.treeProof);
        expect(
          verifyPositionalProof(
            v.treeCipherRoot,
            res.proof.rootProof.cipherRootNode,
            1,
            res.proof.rootProof.treeProof,
            v.treeDepth + 1
          )
        ).toBe(true);
      }
    }
  });
});

describe("2. V(m) SHA-256 Merkle Tree & chunk splitting boundaries", () => {
  it("handles fileSize boundaries correctly and rejects 0-byte files", () => {
    expect(() => computeTreeDimensions(0)).toThrow();
    expect(() => splitIntoChunks(new Uint8Array(0))).toThrow();
    expect(verifyValidity(new Uint8Array(0), ZeroHash as HexString)).toBe(false);

    const sizes = [1, 32, 1024, 1025, 2048, 2049, 5500, 20000];
    for (const size of sizes) {
      const file = makePatternBytes(size, size % 97);
      const split = splitIntoChunks(file);
      let totalLen = 0;
      for (let i = 0; i < split.numChunks; i++) {
        const expLen = expectedChunkLen(size, i);
        expect(split.chunks[i].length).toBe(expLen);
        totalLen += expLen;
      }
      expect(totalLen).toBe(size);

      const root = computeValidityHash(file);
      expect(verifyValidity(file, root)).toBe(true);

      if (size <= CHUNK_SIZE) {
        expect(split.numChunks).toBe(1);
        expect(split.treeDepth).toBe(0);
        expect(root).toBe(sha256Hex(file));
      }
    }
  });

  it("hashes unused power-of-2 padding chunks as SHA256_EMPTY without padding zeros", () => {
    const file = makePatternBytes(1025); // numChunks = 2, chunk[1] = 1 byte
    const tree = buildSha256MerkleTree(file);
    expect(tree.numChunks).toBe(2);
    expect(tree.chunks[1].length).toBe(1);

    const file3 = makePatternBytes(2049); // numChunks = 4, chunk[3] = 0 bytes
    const tree3 = buildSha256MerkleTree(file3);
    expect(tree3.numChunks).toBe(4);
    expect(tree3.chunks[3].length).toBe(0);
    expect(tree3.nodes[4 + 3]).toBe(SHA256_EMPTY);

    // Sửa 1 bit của tệp phải làm verifyValidity trả false
    const mutated = new Uint8Array(file3);
    mutated[2048] ^= 0x01;
    expect(verifyValidity(mutated, tree3.root)).toBe(false);
  });
});

describe("3. Positional Merkle Proof security", () => {
  it("supports N=1 tree with empty proof and depth 0", () => {
    const leaf = keccak256(new Uint8Array([1, 2, 3])) as HexString;
    const tree = buildPositionalMerkleTree([leaf]);
    expect(tree.depth).toBe(0);
    expect(tree.root).toBe(leaf);
    const proof = getPositionalProof(tree, 0);
    expect(proof).toEqual([]);
    expect(verifyPositionalProof(tree.root, leaf, 0, proof, 0)).toBe(true);
  });

  it("rejects swapped sibling positions, wrong index, wrong depth, or out-of-range index", () => {
    const leaves: HexString[] = [0, 1, 2, 3].map(
      (i) => keccak256(new Uint8Array([i])) as HexString
    );
    const tree = buildPositionalMerkleTree(leaves);
    const proof0 = getPositionalProof(tree, 0);
    const proof1 = getPositionalProof(tree, 1);

    expect(verifyPositionalProof(tree.root, leaves[0], 0, proof0, 2)).toBe(true);
    expect(verifyPositionalProof(tree.root, leaves[1], 1, proof1, 2)).toBe(true);

    // Không cho phép tráo vị trí index 0 <-> index 1 (khác với sorted-pair)
    expect(verifyPositionalProof(tree.root, leaves[0], 1, proof0, 2)).toBe(false);
    expect(verifyPositionalProof(tree.root, leaves[1], 0, proof1, 2)).toBe(false);

    // Sai depth / proof length / index >= 2^depth
    expect(verifyPositionalProof(tree.root, leaves[0], 0, proof0, 1)).toBe(false);
    expect(verifyPositionalProof(tree.root, leaves[0], 4, proof0, 2)).toBe(false);
    expect(verifyPositionalProof(tree.root, leaves[0], 0, [...proof0, leaves[0]], 2)).toBe(
      false
    );
  });
});

describe("4. Domain-separated XOR-Keccak256 cipher", () => {
  it("generates unique 32-byte keys and rejects wrong key lengths", () => {
    const k1 = generateSessionKey();
    const k2 = generateSessionKey();
    expect(k1.length).toBe(32);
    expect(k2.length).toBe(32);
    expect(hexlify(k1)).not.toBe(hexlify(k2));
    expect(computeKeyHash(k1)).toBe(keccak256(k1).toLowerCase());

    expect(() => computeKeyHash(new Uint8Array(31))).toThrow();
  });

  it("enforces domain separation (0x01 vs 0x02) and round-trips all chunk lengths", () => {
    const key = generateSessionKey();
    const nodeMask1 = computeNodeMask(key, 1);
    const chunkMask01 = computeChunkMaskBlock(key, 0, 1);
    const chunkMask10 = computeChunkMaskBlock(key, 1, 0);

    expect(hexlify(nodeMask1)).not.toBe(hexlify(chunkMask01));
    expect(hexlify(nodeMask1)).not.toBe(hexlify(chunkMask10));

    const plainNode = sha256Hex(new Uint8Array([9, 8, 7]));
    const cipherNode = encryptNode(key, 5, plainNode);
    expect(cipherNode).not.toBe(plainNode);
    expect(decryptNode(key, 5, cipherNode)).toBe(plainNode);

    for (const len of [0, 1, 17, 32, 33, 1024]) {
      const chunk = makePatternBytes(len, len + 5);
      const cipher = encryptChunk(key, 2, chunk);
      expect(cipher.length).toBe(len);
      expect(decryptChunk(key, 2, cipher)).toEqual(chunk);
    }
  });
});

describe("5. Alice Cheat Simulator & Bob Fraud Proof extraction", () => {
  it("detects BAD_LEAF (byte flip and length corruption) on both N=1 and N=8", () => {
    // N=1 case
    const small = new TextEncoder().encode("small digital asset");
    const smallKey = generateSessionKey();
    const badSmall = tamperBundleForSimulation(null, small, smallKey, "BAD_LEAF");
    const smallVerify = verifyCipherBundle(
      badSmall.bundle,
      badSmall.chunksCipherRoot,
      badSmall.treeCipherRoot,
      badSmall.numChunks
    );
    expect(smallVerify.valid).toBe(true);
    const smallRes = decryptAndVerify(
      badSmall.bundle,
      smallKey,
      badSmall.expectedFileRoot,
      badSmall.fileSize
    );
    expect(smallRes.valid).toBe(false);
    if (!smallRes.valid) {
      expect(smallRes.proof.fraudType).toBe("LEAF");
      if (smallRes.proof.fraudType === "LEAF") {
        expect(smallRes.proof.leafProof.chunkIndex).toBe(0);
        expect(smallRes.proof.leafProof.chunkProof).toEqual([]);
      }
    }

    // N=8 case with corruptLength = true
    const big = makePatternBytes(5500, 42);
    const bigKey = generateSessionKey();
    const badLen = tamperBundleForSimulation(null, big, bigKey, "BAD_LEAF", {
      chunkIndex: 5,
      corruptLength: true,
    });
    // verifyCipherBundle khi truyền fileSize sẽ phát hiện sai kích thước chunk ngay trước khi nạp tiền
    const preCheckWithSize = verifyCipherBundle(
      badLen.bundle,
      badLen.chunksCipherRoot,
      badLen.treeCipherRoot,
      badLen.numChunks,
      badLen.fileSize
    );
    expect(preCheckWithSize.valid).toBe(false);

    // Nhưng ngay cả khi Bob bỏ qua check độ dài trước đó, decryptAndVerify vẫn bắt được ở disputeLeaf
    const resLen = decryptAndVerify(
      badLen.bundle,
      bigKey,
      badLen.expectedFileRoot,
      badLen.fileSize
    );
    expect(resLen.valid).toBe(false);
    if (!resLen.valid) {
      expect(resLen.proof.fraudType).toBe("LEAF");
      if (resLen.proof.fraudType === "LEAF") {
        expect(resLen.proof.leafProof.chunkIndex).toBe(5);
      }
    }
  });

  it("detects BAD_INTERNAL at root parent (1) and deeper internal node (2)", () => {
    const small = makePatternBytes(500);
    expect(() =>
      tamperBundleForSimulation(null, small, generateSessionKey(), "BAD_INTERNAL")
    ).toThrow();

    const big = makePatternBytes(5500, 99);
    for (const parentIndex of [1, 2]) {
      const key = generateSessionKey();
      const bad = tamperBundleForSimulation(null, big, key, "BAD_INTERNAL", {
        targetParentIndex: parentIndex,
      });

      expect(
        verifyCipherBundle(
          bad.bundle,
          bad.chunksCipherRoot,
          bad.treeCipherRoot,
          bad.numChunks,
          bad.fileSize
        ).valid
      ).toBe(true);

      const res = decryptAndVerify(
        bad.bundle,
        key,
        bad.expectedFileRoot,
        bad.fileSize
      );
      expect(res.valid).toBe(false);
      if (!res.valid) {
        expect(res.proof.fraudType).toBe("INTERNAL");
        if (res.proof.fraudType === "INTERNAL") {
          expect(res.proof.internalProof.parentIndex).toBe(parentIndex);
        }
      }
    }
  });

  it("detects BAD_ROOT when Alice encrypts a completely wrong file", () => {
    const file = makePatternBytes(3000, 7);
    const key = generateSessionKey();
    const bad = tamperBundleForSimulation(null, file, key, "BAD_ROOT");

    const res = decryptAndVerify(
      bad.bundle,
      key,
      bad.expectedFileRoot,
      bad.fileSize
    );
    expect(res.valid).toBe(false);
    if (!res.valid) {
      expect(res.proof.fraudType).toBe("ROOT");
    }
  });
});

describe("6. Bob fake proof builders, bundle integrity, serialization & shared types", () => {
  it("builds valid Merkle proofs for honest bundles (used to test Smart Contract revert)", () => {
    const file = makePatternBytes(3500, 11);
    const prepared = prepareDealBundle(file);

    const fakeRoot = buildFakeRootProof(prepared.bundle);
    expect(
      verifyPositionalProof(
        prepared.treeCipherRoot,
        fakeRoot.cipherRootNode,
        1,
        fakeRoot.treeProof,
        prepared.treeDepth + 1
      )
    ).toBe(true);

    const fakeInternal = buildFakeInternalProof(prepared.bundle, 1);
    expect(
      verifyPositionalProof(
        prepared.treeCipherRoot,
        fakeInternal.cipherNodes[0],
        1,
        fakeInternal.parentProof,
        prepared.treeDepth + 1
      )
    ).toBe(true);

    const fakeLeaf = buildFakeLeafProof(prepared.bundle, 2);
    expect(
      verifyPositionalProof(
        prepared.chunksCipherRoot,
        keccak256(getBytes(fakeLeaf.cipherChunk)) as HexString,
        2,
        fakeLeaf.chunkProof,
        prepared.treeDepth
      )
    ).toBe(true);
  });

  it("rejects mismatched commitments or corrupted bundle metadata in verifyCipherBundle", () => {
    const prepared = prepareDealBundle(makePatternBytes(2500, 3));

    expect(
      verifyCipherBundle(
        prepared.bundle,
        ZeroHash as HexString,
        prepared.treeCipherRoot,
        prepared.numChunks,
        prepared.fileSize
      ).valid
    ).toBe(false);

    const badTree0 = {
      ...prepared.bundle,
      encryptedTree: [
        prepared.expectedFileRoot,
        ...prepared.bundle.encryptedTree.slice(1),
      ],
    };
    expect(
      verifyCipherBundle(
        badTree0,
        prepared.chunksCipherRoot,
        prepared.treeCipherRoot,
        prepared.numChunks
      ).valid
    ).toBe(false);
  });

  it("round-trips serializeBundle / deserializeBundle and stays compatible with @fairswap/shared types", () => {
    const file = makePatternBytes(2200, 13);
    const prepared = prepareDealBundle(file);

    const json = serializeBundle(prepared.bundle);
    const parsed = deserializeBundle(json);
    expect(parsed).toEqual(prepared.bundle);
    expect(() => deserializeBundle('{"version": 2}')).toThrow();

    // Compile-time type compatibility check with @fairswap/shared
    const sharedBundle: SharedCiphertextBundle = parsed;
    const result = decryptAndVerify(
      sharedBundle,
      prepared.sessionKey,
      prepared.expectedFileRoot,
      prepared.fileSize
    );
    expect(result.valid).toBe(true);

    const sharedRootProof: SharedRootDisputeProof = buildFakeRootProof(sharedBundle);
    const sharedInternalProof: SharedInternalDisputeProof = buildFakeInternalProof(
      sharedBundle,
      1
    );
    const sharedLeafProof: SharedLeafDisputeProof = buildFakeLeafProof(sharedBundle, 0);
    expect(sharedRootProof.cipherRootNode).toBeTruthy();
    expect(sharedInternalProof.cipherNodes).toHaveLength(3);
    expect(sharedLeafProof.chunkIndex).toBe(0);
    expect([
      FraudType.NONE,
      FraudType.ROOT,
      FraudType.INTERNAL,
      FraudType.LEAF,
    ]).toEqual([
      SharedFraudType.NONE,
      SharedFraudType.ROOT,
      SharedFraudType.INTERNAL,
      SharedFraudType.LEAF,
    ]);
  });
});

describe("7. Universal JS environment check", () => {
  it("uses zero Node-specific APIs (node:*, fs, Buffer) inside packages/crypto/src/", () => {
    const testDir = path.dirname(fileURLToPath(import.meta.url));
    const srcDir = path.resolve(testDir, "../src");
    const files = fs.readdirSync(srcDir).filter((f) => f.endsWith(".ts"));
    expect(files.length).toBeGreaterThanOrEqual(6);

    for (const file of files) {
      const raw = fs.readFileSync(path.join(srcDir, file), "utf8");
      const codeOnly = raw
        .replace(/\/\*[\s\S]*?\*\//g, "")
        .replace(/\/\/.*$/gm, "");
      expect(codeOnly).not.toMatch(/from\s+["']node:/);
      expect(codeOnly).not.toMatch(/from\s+["']fs["']/);
      expect(codeOnly).not.toMatch(/\brequire\s*\(/);
      expect(codeOnly).not.toMatch(/\bBuffer\b/);
    }
  });
});

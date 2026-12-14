import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ethers } from "ethers";

const CHUNK_SIZE = 1024;
const DOMAIN_NODE = 0x01;
const DOMAIN_CHUNK = 0x02;
const SHA256_EMPTY =
  "0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUTPUT_PATH = path.resolve(__dirname, "../test-vectors.json");

function sha256Hex(bytes) {
  return "0x" + createHash("sha256").update(bytes).digest("hex");
}

function concatBytes(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function computeTreeDimensions(fileSize) {
  if (fileSize <= 0) {
    throw new Error("fileSize must be > 0");
  }
  const minChunks = Math.ceil(fileSize / CHUNK_SIZE);
  let numChunks = 1;
  let treeDepth = 0;
  while (numChunks < minChunks) {
    numChunks *= 2;
    treeDepth += 1;
  }
  return { numChunks, treeDepth };
}

function expectedChunkLen(fileSize, chunkIndex) {
  const start = chunkIndex * CHUNK_SIZE;
  if (start >= fileSize) return 0;
  const rem = fileSize - start;
  return rem >= CHUNK_SIZE ? CHUNK_SIZE : rem;
}

function splitIntoChunks(fileBytes, numChunks) {
  const chunks = [];
  for (let i = 0; i < numChunks; i++) {
    const start = i * CHUNK_SIZE;
    const len = expectedChunkLen(fileBytes.length, i);
    chunks.push(fileBytes.slice(start, start + len));
  }
  return chunks;
}

function buildSha256MerkleTree(chunks, numChunks) {
  const nodes = new Array(2 * numChunks).fill(ethers.ZeroHash);
  for (let i = 0; i < numChunks; i++) {
    nodes[numChunks + i] = sha256Hex(chunks[i]);
  }
  for (let j = numChunks - 1; j >= 1; j--) {
    const combined = concatBytes(
      ethers.getBytes(nodes[2 * j]),
      ethers.getBytes(nodes[2 * j + 1])
    );
    nodes[j] = sha256Hex(combined);
  }
  return nodes;
}

function xorNode(keyHex, nodeIndex, valueHex) {
  const mask = ethers.getBytes(
    ethers.keccak256(
      ethers.solidityPacked(
        ["bytes32", "uint8", "uint256"],
        [keyHex, DOMAIN_NODE, BigInt(nodeIndex)]
      )
    )
  );
  const val = ethers.getBytes(valueHex);
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = val[i] ^ mask[i];
  }
  return ethers.hexlify(out);
}

function xorChunk(keyHex, chunkIndex, dataBytes) {
  if (dataBytes.length === 0) {
    return new Uint8Array(0);
  }
  const out = new Uint8Array(dataBytes.length);
  let mask = null;
  for (let pos = 0; pos < dataBytes.length; pos++) {
    if (pos % 32 === 0) {
      const blockIndex = Math.floor(pos / 32);
      mask = ethers.getBytes(
        ethers.keccak256(
          ethers.solidityPacked(
            ["bytes32", "uint8", "uint256", "uint256"],
            [keyHex, DOMAIN_CHUNK, BigInt(chunkIndex), BigInt(blockIndex)]
          )
        )
      );
    }
    out[pos] = dataBytes[pos] ^ mask[pos % 32];
  }
  return out;
}

function buildPositionalMerkleTree(leavesHex) {
  const layers = [leavesHex.slice()];
  while (layers[layers.length - 1].length > 1) {
    const prev = layers[layers.length - 1];
    const next = [];
    for (let i = 0; i < prev.length; i += 2) {
      const combined = concatBytes(
        ethers.getBytes(prev[i]),
        ethers.getBytes(prev[i + 1])
      );
      next.push(ethers.keccak256(combined));
    }
    layers.push(next);
  }
  return layers;
}

function getPositionalProof(layers, index) {
  const depth = layers.length - 1;
  const proof = [];
  let idx = index;
  for (let level = 0; level < depth; level++) {
    const siblingIdx = (idx & 1) === 0 ? idx + 1 : idx - 1;
    proof.push(layers[level][siblingIdx]);
    idx >>= 1;
  }
  return proof;
}

function verifyPositionalMerkleProof(root, leaf, index, proof, depth) {
  if (proof.length !== depth) return false;
  let computed = leaf;
  let idx = index;
  for (let level = 0; level < depth; level++) {
    const sibling = proof[level];
    if ((idx & 1) === 0) {
      computed = ethers.keccak256(
        concatBytes(ethers.getBytes(computed), ethers.getBytes(sibling))
      );
    } else {
      computed = ethers.keccak256(
        concatBytes(ethers.getBytes(sibling), ethers.getBytes(computed))
      );
    }
    idx >>= 1;
  }
  return idx === 0 && computed.toLowerCase() === root.toLowerCase();
}

function deterministicBytes(length, seedLabel) {
  const out = new Uint8Array(length);
  let offset = 0;
  let counter = 0;
  while (offset < length) {
    const digest = createHash("sha256")
      .update(`${seedLabel}:${counter}`)
      .digest();
    const take = Math.min(digest.length, length - offset);
    out.set(digest.subarray(0, take), offset);
    offset += take;
    counter += 1;
  }
  return out;
}

function encryptDeal(chunks, treeNodes, fileSize, numChunks, treeDepth, keyHex) {
  const encryptedChunks = [];
  const chunkLeafHashes = [];
  for (let i = 0; i < numChunks; i++) {
    const cBytes = xorChunk(keyHex, i, chunks[i]);
    const cHex = ethers.hexlify(cBytes);
    encryptedChunks.push(cHex);
    chunkLeafHashes.push(ethers.keccak256(cBytes));
  }

  const encryptedTree = new Array(2 * numChunks).fill(ethers.ZeroHash);
  for (let j = 1; j < 2 * numChunks; j++) {
    encryptedTree[j] = xorNode(keyHex, j, treeNodes[j]);
  }

  const chunksLayers = buildPositionalMerkleTree(chunkLeafHashes);
  const treeLayers = buildPositionalMerkleTree(encryptedTree);

  return {
    bundle: {
      version: 1,
      fileSize,
      numChunks,
      treeDepth,
      encryptedChunks,
      encryptedTree,
    },
    chunksCipherRoot: chunksLayers[chunksLayers.length - 1][0],
    treeCipherRoot: treeLayers[treeLayers.length - 1][0],
    chunksLayers,
    treeLayers,
  };
}

function decryptAndVerifyVector(v) {
  const { bundle, sessionKey, expectedFileRoot, fileSize } = v;
  const { numChunks, treeDepth, encryptedChunks, encryptedTree } = bundle;

  const chunkLeaves = encryptedChunks.map((c) =>
    ethers.keccak256(ethers.getBytes(c))
  );
  const chunksLayers = buildPositionalMerkleTree(chunkLeaves);
  const treeLayers = buildPositionalMerkleTree(encryptedTree);

  const computedChunksRoot = chunksLayers[chunksLayers.length - 1][0];
  const computedTreeRoot = treeLayers[treeLayers.length - 1][0];

  if (computedChunksRoot !== v.chunksCipherRoot) {
    throw new Error(`[${v.id}] chunksCipherRoot mismatch`);
  }
  if (computedTreeRoot !== v.treeCipherRoot) {
    throw new Error(`[${v.id}] treeCipherRoot mismatch`);
  }
  if (
    ethers.keccak256(sessionKey).toLowerCase() !== v.keyHash.toLowerCase()
  ) {
    throw new Error(`[${v.id}] keyHash mismatch`);
  }
  if (encryptedTree[0] !== ethers.ZeroHash) {
    throw new Error(`[${v.id}] encryptedTree[0] must be zero hash`);
  }

  // Decrypt tree and chunks
  const decodedTree = new Array(2 * numChunks).fill(ethers.ZeroHash);
  for (let j = 1; j < 2 * numChunks; j++) {
    decodedTree[j] = xorNode(sessionKey, j, encryptedTree[j]);
  }
  const decodedChunks = [];
  for (let i = 0; i < numChunks; i++) {
    decodedChunks.push(
      xorChunk(sessionKey, i, ethers.getBytes(encryptedChunks[i]))
    );
  }

  if (v.expectedValid) {
    if (decodedTree[1] !== expectedFileRoot) {
      throw new Error(`[${v.id}] root mismatch in valid vector`);
    }
    for (let j = 1; j < numChunks; j++) {
      const expected = sha256Hex(
        concatBytes(
          ethers.getBytes(decodedTree[2 * j]),
          ethers.getBytes(decodedTree[2 * j + 1])
        )
      );
      if (expected !== decodedTree[j]) {
        throw new Error(`[${v.id}] internal node ${j} mismatch in valid vector`);
      }
    }
    const rebuilt = [];
    for (let i = 0; i < numChunks; i++) {
      const expLen = expectedChunkLen(fileSize, i);
      if (decodedChunks[i].length !== expLen) {
        throw new Error(`[${v.id}] chunk ${i} length mismatch`);
      }
      if (sha256Hex(decodedChunks[i]) !== decodedTree[numChunks + i]) {
        throw new Error(`[${v.id}] leaf ${i} hash mismatch`);
      }
      rebuilt.push(decodedChunks[i]);
    }
    const merged = Buffer.concat(rebuilt.map((u) => Buffer.from(u)));
    if (merged.toString("base64") !== v.fileBase64) {
      throw new Error(`[${v.id}] reconstructed file does not match original`);
    }
    if (numChunks === 1 && sha256Hex(merged) !== expectedFileRoot) {
      throw new Error(`[${v.id}] N=1 root must equal SHA256(file)`);
    }
    return;
  }

  // Fraud vectors verification
  if (!v.fraudCase) {
    throw new Error(`[${v.id}] invalid vector missing fraudCase`);
  }
  if (v.fraudCase.fraudType === "ROOT") {
    const rd = v.fraudCase.rootDispute;
    const ok = verifyPositionalMerkleProof(
      v.treeCipherRoot,
      rd.cipherRootNode,
      1,
      rd.treeProof,
      treeDepth + 1
    );
    if (!ok) throw new Error(`[${v.id}] root treeProof invalid`);
    const decRoot = xorNode(sessionKey, 1, rd.cipherRootNode);
    if (decRoot !== rd.decryptedRootNode || decRoot === expectedFileRoot) {
      throw new Error(`[${v.id}] root fraud predicate failed`);
    }
  } else if (v.fraudCase.fraudType === "INTERNAL") {
    const idisp = v.fraudCase.internalDispute;
    const p = idisp.parentIndex;
    const okP = verifyPositionalMerkleProof(
      v.treeCipherRoot,
      idisp.cipherNodes[0],
      p,
      idisp.parentProof,
      treeDepth + 1
    );
    const okL = verifyPositionalMerkleProof(
      v.treeCipherRoot,
      idisp.cipherNodes[1],
      2 * p,
      idisp.leftProof,
      treeDepth + 1
    );
    const okR = verifyPositionalMerkleProof(
      v.treeCipherRoot,
      idisp.cipherNodes[2],
      2 * p + 1,
      idisp.rightProof,
      treeDepth + 1
    );
    if (!okP || !okL || !okR) {
      throw new Error(`[${v.id}] internal dispute proofs invalid`);
    }
    const xp = xorNode(sessionKey, p, idisp.cipherNodes[0]);
    const xl = xorNode(sessionKey, 2 * p, idisp.cipherNodes[1]);
    const xr = xorNode(sessionKey, 2 * p + 1, idisp.cipherNodes[2]);
    const computedParent = sha256Hex(
      concatBytes(ethers.getBytes(xl), ethers.getBytes(xr))
    );
    if (
      xp !== idisp.decryptedNodes[0] ||
      xl !== idisp.decryptedNodes[1] ||
      xr !== idisp.decryptedNodes[2] ||
      computedParent === xp
    ) {
      throw new Error(`[${v.id}] internal fraud predicate failed`);
    }
    // Also verify root wasn't tampered (only internal node catches it!)
    if (decodedTree[1] !== expectedFileRoot) {
      throw new Error(`[${v.id}] internal fraud vector should keep root == d`);
    }
  } else if (v.fraudCase.fraudType === "LEAF") {
    const ld = v.fraudCase.leafDispute;
    const okChunk = verifyPositionalMerkleProof(
      v.chunksCipherRoot,
      ethers.keccak256(ethers.getBytes(ld.cipherChunk)),
      ld.chunkIndex,
      ld.chunkProof,
      treeDepth
    );
    const okTree = verifyPositionalMerkleProof(
      v.treeCipherRoot,
      ld.cipherLeafNode,
      numChunks + ld.chunkIndex,
      ld.treeProof,
      treeDepth + 1
    );
    if (!okChunk || !okTree) {
      throw new Error(`[${v.id}] leaf dispute proofs invalid`);
    }
    const decChunk = xorChunk(
      sessionKey,
      ld.chunkIndex,
      ethers.getBytes(ld.cipherChunk)
    );
    const decLeaf = xorNode(
      sessionKey,
      numChunks + ld.chunkIndex,
      ld.cipherLeafNode
    );
    const lengthOk = decChunk.length === expectedChunkLen(fileSize, ld.chunkIndex);
    const hashOk = sha256Hex(decChunk) === decLeaf;
    if (lengthOk && hashOk) {
      throw new Error(`[${v.id}] leaf fraud predicate failed (no fraud found)`);
    }
  }
}

function generateAllVectors() {
  // Sanity check standard primitives
  if (
    ethers.keccak256("0x") !==
    "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
  ) {
    throw new Error("Keccak256 sanity check failed");
  }
  if (sha256Hex(new Uint8Array(0)) !== SHA256_EMPTY) {
    throw new Error("SHA256_EMPTY sanity check failed");
  }

  const vectors = [];

  // Vector 1: small_file_n1 (45 bytes <= 1024 => N=1, h=0, V(m) == SHA256(m))
  {
    const fileBytes = Buffer.from(
      "FairSwap digital file sample <= 1024 bytes!",
      "utf8"
    );
    const key = ethers.keccak256(ethers.toUtf8Bytes("vector-1-session-key"));
    const { numChunks, treeDepth } = computeTreeDimensions(fileBytes.length);
    const chunks = splitIntoChunks(fileBytes, numChunks);
    const treeNodes = buildSha256MerkleTree(chunks, numChunks);
    const enc = encryptDeal(
      chunks,
      treeNodes,
      fileBytes.length,
      numChunks,
      treeDepth,
      key
    );
    vectors.push({
      id: "small_file_n1",
      description:
        "Valid small file (43 bytes <= 1024, N=1, h=0): V(m) degenerates to SHA256(m) == d",
      fileBase64: fileBytes.toString("base64"),
      fileSize: fileBytes.length,
      numChunks,
      treeDepth,
      expectedFileRoot: treeNodes[1],
      sessionKey: key,
      keyHash: ethers.keccak256(key),
      chunksCipherRoot: enc.chunksCipherRoot,
      treeCipherRoot: enc.treeCipherRoot,
      bundle: enc.bundle,
      expectedValid: true,
      fraudCase: null,
    });
  }

  // Prepare 5500-byte honest file (N=8, h=3: 5 full chunks + 1 partial 380B + 2 empty 0B chunks)
  const honest5500 = deterministicBytes(5500, "honest-file-5500");
  const dims8 = computeTreeDimensions(honest5500.length);
  const honestChunks = splitIntoChunks(honest5500, dims8.numChunks);
  const honestTree = buildSha256MerkleTree(honestChunks, dims8.numChunks);
  const honestExpectedRoot = honestTree[1];

  // Vector 2: multi_chunk_n8
  {
    const key = ethers.keccak256(ethers.toUtf8Bytes("vector-2-session-key"));
    const enc = encryptDeal(
      honestChunks,
      honestTree,
      honest5500.length,
      dims8.numChunks,
      dims8.treeDepth,
      key
    );
    vectors.push({
      id: "multi_chunk_n8",
      description:
        "Valid multi-chunk file (5500 bytes, N=8, h=3: 5x1024B + 380B + 2x0B empty chunks)",
      fileBase64: Buffer.from(honest5500).toString("base64"),
      fileSize: honest5500.length,
      numChunks: dims8.numChunks,
      treeDepth: dims8.treeDepth,
      expectedFileRoot: honestExpectedRoot,
      sessionKey: key,
      keyHash: ethers.keccak256(key),
      chunksCipherRoot: enc.chunksCipherRoot,
      treeCipherRoot: enc.treeCipherRoot,
      bundle: enc.bundle,
      expectedValid: true,
      fraudCase: null,
    });
  }

  // Vector 3: fraud_leaf_n8 (Alice corrupts 1 byte of chunk 3 while keeping honest Merkle tree)
  {
    const key = ethers.keccak256(ethers.toUtf8Bytes("vector-3-session-key"));
    const tamperedChunks = honestChunks.map((c) => new Uint8Array(c));
    tamperedChunks[3][0] ^= 0xff;
    const enc = encryptDeal(
      tamperedChunks,
      honestTree,
      honest5500.length,
      dims8.numChunks,
      dims8.treeDepth,
      key
    );
    const chunkIndex = 3;
    const leafNodeIndex = dims8.numChunks + chunkIndex;
    vectors.push({
      id: "fraud_leaf_n8",
      description:
        "Alice flips 1 byte in chunk 3 before encryption while keeping honest tree: caught by disputeLeaf(3)",
      fileBase64: Buffer.from(honest5500).toString("base64"),
      fileSize: honest5500.length,
      numChunks: dims8.numChunks,
      treeDepth: dims8.treeDepth,
      expectedFileRoot: honestExpectedRoot,
      sessionKey: key,
      keyHash: ethers.keccak256(key),
      chunksCipherRoot: enc.chunksCipherRoot,
      treeCipherRoot: enc.treeCipherRoot,
      bundle: enc.bundle,
      expectedValid: false,
      fraudCase: {
        fraudType: "LEAF",
        leafDispute: {
          chunkIndex,
          cipherChunk: enc.bundle.encryptedChunks[chunkIndex],
          cipherLeafNode: enc.bundle.encryptedTree[leafNodeIndex],
          chunkProof: getPositionalProof(enc.chunksLayers, chunkIndex),
          treeProof: getPositionalProof(enc.treeLayers, leafNodeIndex),
          decryptedChunkHex: ethers.hexlify(tamperedChunks[chunkIndex]),
          decryptedLeafNode: honestTree[leafNodeIndex],
          expectedChunkLength: expectedChunkLen(honest5500.length, chunkIndex),
        },
      },
    });
  }

  // Fake 5500-byte file for internal & root fraud vectors
  const fake5500 = deterministicBytes(5500, "fake-file-5500");
  const fakeChunks = splitIntoChunks(fake5500, dims8.numChunks);
  const fakeTree = buildSha256MerkleTree(fakeChunks, dims8.numChunks);

  // Vector 4: fraud_internal_n8 (Alice sends fake file with consistent subtrees, overwrites x[1] = honestExpectedRoot)
  {
    const key = ethers.keccak256(ethers.toUtf8Bytes("vector-4-session-key"));
    const forgedTree = fakeTree.slice();
    forgedTree[1] = honestExpectedRoot; // tricks root check; leaves also match fakeChunks!
    const enc = encryptDeal(
      fakeChunks,
      forgedTree,
      honest5500.length,
      dims8.numChunks,
      dims8.treeDepth,
      key
    );
    const parentIndex = 1;
    vectors.push({
      id: "fraud_internal_n8",
      description:
        "Alice encrypts fake file & valid subtrees, overwrites root x[1]=d: caught ONLY by disputeInternalNode(1)",
      fileBase64: Buffer.from(honest5500).toString("base64"),
      fileSize: honest5500.length,
      numChunks: dims8.numChunks,
      treeDepth: dims8.treeDepth,
      expectedFileRoot: honestExpectedRoot,
      sessionKey: key,
      keyHash: ethers.keccak256(key),
      chunksCipherRoot: enc.chunksCipherRoot,
      treeCipherRoot: enc.treeCipherRoot,
      bundle: enc.bundle,
      expectedValid: false,
      fraudCase: {
        fraudType: "INTERNAL",
        internalDispute: {
          parentIndex,
          cipherNodes: [
            enc.bundle.encryptedTree[parentIndex],
            enc.bundle.encryptedTree[2 * parentIndex],
            enc.bundle.encryptedTree[2 * parentIndex + 1],
          ],
          parentProof: getPositionalProof(enc.treeLayers, parentIndex),
          leftProof: getPositionalProof(enc.treeLayers, 2 * parentIndex),
          rightProof: getPositionalProof(enc.treeLayers, 2 * parentIndex + 1),
          decryptedNodes: [
            forgedTree[parentIndex],
            forgedTree[2 * parentIndex],
            forgedTree[2 * parentIndex + 1],
          ],
        },
      },
    });
  }

  // Vector 5: fraud_root_n8 (Alice encrypts fake file cleanly, so root x[1] != honestExpectedRoot)
  {
    const key = ethers.keccak256(ethers.toUtf8Bytes("vector-5-session-key"));
    const enc = encryptDeal(
      fakeChunks,
      fakeTree,
      honest5500.length,
      dims8.numChunks,
      dims8.treeDepth,
      key
    );
    vectors.push({
      id: "fraud_root_n8",
      description:
        "Alice encrypts wrong file cleanly (decrypted root != d): caught directly by disputeRoot",
      fileBase64: Buffer.from(honest5500).toString("base64"),
      fileSize: honest5500.length,
      numChunks: dims8.numChunks,
      treeDepth: dims8.treeDepth,
      expectedFileRoot: honestExpectedRoot,
      sessionKey: key,
      keyHash: ethers.keccak256(key),
      chunksCipherRoot: enc.chunksCipherRoot,
      treeCipherRoot: enc.treeCipherRoot,
      bundle: enc.bundle,
      expectedValid: false,
      fraudCase: {
        fraudType: "ROOT",
        rootDispute: {
          cipherRootNode: enc.bundle.encryptedTree[1],
          treeProof: getPositionalProof(enc.treeLayers, 1),
          decryptedRootNode: fakeTree[1],
        },
      },
    });
  }

  // Verify every generated vector before writing
  for (const v of vectors) {
    decryptAndVerifyVector(v);
  }

  return {
    specVersion: "1.0.0",
    generatedAt: "2026-12-14T09:33:00+07:00",
    chunkSize: CHUNK_SIZE,
    vectors,
  };
}

const verifyOnly = process.argv.includes("--verify");

if (verifyOnly) {
  if (!fs.existsSync(OUTPUT_PATH)) {
    console.error(`Missing ${OUTPUT_PATH}. Run generate:vectors first.`);
    process.exit(1);
  }
  const existing = JSON.parse(fs.readFileSync(OUTPUT_PATH, "utf8"));
  if (!Array.isArray(existing.vectors) || existing.vectors.length !== 5) {
    console.error("Invalid test-vectors.json structure");
    process.exit(1);
  }
  for (const v of existing.vectors) {
    decryptAndVerifyVector(v);
  }
  console.log(
    `[OK] Verified ${existing.vectors.length} Golden Test Vectors in ${OUTPUT_PATH}`
  );
} else {
  const payload = generateAllVectors();
  fs.writeFileSync(OUTPUT_PATH, JSON.stringify(payload, null, 2) + "\n", "utf8");
  console.log(
    `[OK] Generated and verified ${payload.vectors.length} Golden Test Vectors -> ${OUTPUT_PATH}`
  );
}

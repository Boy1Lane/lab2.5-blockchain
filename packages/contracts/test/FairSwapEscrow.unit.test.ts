import fs from "node:fs";
import path from "node:path";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import { expect } from "chai";
import { ethers } from "hardhat";
import type { GoldenTestVectorsFile } from "../../shared/api-types";
import type { FairSwapEscrow } from "../typechain-types";

const VECTORS_PATH = path.resolve(__dirname, "../../shared/test-vectors.json");
const vectorsFile: GoldenTestVectorsFile = JSON.parse(
  fs.readFileSync(VECTORS_PATH, "utf8")
);

function getVector(id: string) {
  const vec = vectorsFile.vectors.find((v) => v.id === id);
  if (!vec) {
    throw new Error(`Missing golden vector: ${id}`);
  }
  return vec;
}

function buildMerkleTree(leavesHex: string[]) {
  const layers: string[][] = [leavesHex.slice()];
  while (layers[layers.length - 1].length > 1) {
    const prev = layers[layers.length - 1];
    const next: string[] = [];
    for (let i = 0; i < prev.length; i += 2) {
      next.push(
        ethers.solidityPackedKeccak256(
          ["bytes32", "bytes32"],
          [prev[i], prev[i + 1]]
        )
      );
    }
    layers.push(next);
  }
  return {
    root: layers[layers.length - 1][0],
    proof(index: number): string[] {
      const out: string[] = [];
      let idx = index;
      for (let level = 0; level < layers.length - 1; level++) {
        out.push(layers[level][idx ^ 1]);
        idx >>= 1;
      }
      return out;
    },
  };
}

function buildPositionalProof(leavesHex: string[], index: number): string[] {
  return buildMerkleTree(leavesHex).proof(index);
}

async function futureDeadlines(offset = 100) {
  const now = await time.latest();
  return {
    tAccept: now + offset,
    tReveal: now + offset * 2,
    tDispute: now + offset * 3,
  };
}

describe("FairSwapEscrow", function () {
  const PRICE = ethers.parseEther("1.0");
  const DEPOSIT = ethers.parseEther("0.2");

  async function deployFixture() {
    const [seller, buyer, eve] = await ethers.getSigners();
    const factory = await ethers.getContractFactory("FairSwapEscrow");
    const escrow = (await factory.deploy()) as unknown as FairSwapEscrow;
    await escrow.waitForDeployment();
    return { escrow, seller, buyer, eve };
  }

  async function createFromVector(
    escrow: FairSwapEscrow,
    seller: Awaited<ReturnType<typeof ethers.getSigners>>[number],
    buyerAddress: string,
    vecId: string
  ) {
    const vec = getVector(vecId);
    const deadlines = await futureDeadlines();
    const tx = await escrow.connect(seller).createDeal(
      {
        buyer: buyerAddress,
        price: PRICE,
        expectedFileRoot: vec.expectedFileRoot,
        fileSize: vec.fileSize,
        numChunks: vec.numChunks,
        treeDepth: vec.treeDepth,
        chunksCipherRoot: vec.chunksCipherRoot,
        treeCipherRoot: vec.treeCipherRoot,
        keyHash: vec.keyHash,
        ...deadlines,
      },
      { value: DEPOSIT }
    );
    await tx.wait();
    const dealId = await escrow.dealCount();
    return { vec, deadlines, dealId };
  }

  describe("Deployment & Validation", function () {
    it("sets CHUNK_SIZE = 1024 and reverts getDeal for invalid IDs", async function () {
      const { escrow } = await deployFixture();
      expect(await escrow.CHUNK_SIZE()).to.equal(1024);
      expect(await escrow.dealCount()).to.equal(0);
      await expect(escrow.getDeal(0)).to.be.revertedWithCustomError(
        escrow,
        "InvalidDealId"
      );
      await expect(escrow.getDeal(1)).to.be.revertedWithCustomError(
        escrow,
        "InvalidDealId"
      );
    });

    it("rejects invalid addresses, amounts, file parameters, and deadlines in createDeal", async function () {
      const { escrow, seller, buyer } = await deployFixture();
      const vec = getVector("multi_chunk_n8");
      const deadlines = await futureDeadlines();
      const baseParams = {
        buyer: buyer.address,
        price: PRICE,
        expectedFileRoot: vec.expectedFileRoot,
        fileSize: vec.fileSize,
        numChunks: vec.numChunks,
        treeDepth: vec.treeDepth,
        chunksCipherRoot: vec.chunksCipherRoot,
        treeCipherRoot: vec.treeCipherRoot,
        keyHash: vec.keyHash,
        ...deadlines,
      };

      await expect(
        escrow
          .connect(seller)
          .createDeal(
            { ...baseParams, buyer: ethers.ZeroAddress },
            { value: DEPOSIT }
          )
      ).to.be.revertedWithCustomError(escrow, "InvalidAddress");

      await expect(
        escrow
          .connect(seller)
          .createDeal(
            { ...baseParams, buyer: seller.address },
            { value: DEPOSIT }
          )
      ).to.be.revertedWithCustomError(escrow, "InvalidAddress");

      await expect(
        escrow
          .connect(seller)
          .createDeal({ ...baseParams, price: 0 }, { value: DEPOSIT })
      ).to.be.revertedWithCustomError(escrow, "InvalidAmount");

      await expect(
        escrow.connect(seller).createDeal(baseParams, { value: 0 })
      ).to.be.revertedWithCustomError(escrow, "InvalidAmount");

      await expect(
        escrow
          .connect(seller)
          .createDeal({ ...baseParams, fileSize: 0 }, { value: DEPOSIT })
      ).to.be.revertedWithCustomError(escrow, "InvalidFileParameters");

      await expect(
        escrow
          .connect(seller)
          .createDeal({ ...baseParams, numChunks: 4 }, { value: DEPOSIT })
      ).to.be.revertedWithCustomError(escrow, "InvalidFileParameters");

      // Oversized power-of-2 (5500 bytes should be N=8, not N=16)
      await expect(
        escrow
          .connect(seller)
          .createDeal(
            { ...baseParams, numChunks: 16, treeDepth: 4 },
            { value: DEPOSIT }
          )
      ).to.be.revertedWithCustomError(escrow, "InvalidFileParameters");

      await expect(
        escrow
          .connect(seller)
          .createDeal(
            { ...baseParams, tReveal: deadlines.tAccept },
            { value: DEPOSIT }
          )
      ).to.be.revertedWithCustomError(escrow, "InvalidDeadlines");
    });
  });

  describe("Golden Vectors — Happy Path", function () {
    it("Vector 1 (small_file_n1): completes via confirmDelivery and rejects fake disputes", async function () {
      const { escrow, seller, buyer } = await deployFixture();
      const { vec, dealId } = await createFromVector(
        escrow,
        seller,
        buyer.address,
        "small_file_n1"
      );

      await expect(escrow.connect(buyer).fundDeal(dealId, { value: PRICE }))
        .to.emit(escrow, "DealFunded")
        .withArgs(dealId, buyer.address, PRICE);

      await expect(escrow.connect(seller).revealKey(dealId, vec.sessionKey))
        .to.emit(escrow, "KeyRevealed")
        .withArgs(dealId, vec.sessionKey);

      const treeProofRoot = buildPositionalProof(vec.bundle.encryptedTree, 1);
      await expect(
        escrow
          .connect(buyer)
          .disputeRoot(dealId, vec.bundle.encryptedTree[1], treeProofRoot)
      ).to.be.revertedWithCustomError(escrow, "NoFraudDetected");

      await expect(
        escrow
          .connect(buyer)
          .disputeLeaf(
            dealId,
            0,
            vec.bundle.encryptedChunks[0],
            vec.bundle.encryptedTree[1],
            [],
            treeProofRoot
          )
      ).to.be.revertedWithCustomError(escrow, "NoFraudDetected");

      const sellerBalBefore = await ethers.provider.getBalance(seller.address);
      const tx = await escrow.connect(buyer).confirmDelivery(dealId);
      await expect(tx)
        .to.emit(escrow, "DealCompleted")
        .withArgs(dealId, seller.address, PRICE + DEPOSIT);
      const sellerBalAfter = await ethers.provider.getBalance(seller.address);

      expect(sellerBalAfter - sellerBalBefore).to.equal(PRICE + DEPOSIT);
      const deal = await escrow.getDeal(dealId);
      expect(deal.state).to.equal(3); // COMPLETED
    });

    it("Vector 2 (multi_chunk_n8): completes via claimPayment after tDispute and rejects fake disputes on full and empty chunks", async function () {
      const { escrow, seller, buyer } = await deployFixture();
      const { vec, deadlines, dealId } = await createFromVector(
        escrow,
        seller,
        buyer.address,
        "multi_chunk_n8"
      );

      await escrow.connect(buyer).fundDeal(dealId, { value: PRICE });
      await escrow.connect(seller).revealKey(dealId, vec.sessionKey);

      // Fake disputeRoot must revert
      await expect(
        escrow
          .connect(buyer)
          .disputeRoot(
            dealId,
            vec.bundle.encryptedTree[1],
            buildPositionalProof(vec.bundle.encryptedTree, 1)
          )
      ).to.be.revertedWithCustomError(escrow, "NoFraudDetected");

      // Fake disputeInternalNode(1) must revert
      await expect(
        escrow
          .connect(buyer)
          .disputeInternalNode(
            dealId,
            1,
            [
              vec.bundle.encryptedTree[1],
              vec.bundle.encryptedTree[2],
              vec.bundle.encryptedTree[3],
            ],
            buildPositionalProof(vec.bundle.encryptedTree, 1),
            buildPositionalProof(vec.bundle.encryptedTree, 2),
            buildPositionalProof(vec.bundle.encryptedTree, 3)
          )
      ).to.be.revertedWithCustomError(escrow, "NoFraudDetected");

      // Fake disputeLeaf on partial chunk 5 (380 bytes) & empty padding chunk 7 (0 bytes) must revert
      const chunkLeaves = vec.bundle.encryptedChunks.map((c) =>
        ethers.keccak256(c)
      );
      for (const idx of [5, 7]) {
        await expect(
          escrow
            .connect(buyer)
            .disputeLeaf(
              dealId,
              idx,
              vec.bundle.encryptedChunks[idx],
              vec.bundle.encryptedTree[vec.numChunks + idx],
              buildPositionalProof(chunkLeaves, idx),
              buildPositionalProof(
                vec.bundle.encryptedTree,
                vec.numChunks + idx
              )
            )
        ).to.be.revertedWithCustomError(escrow, "NoFraudDetected");
      }

      // Boundary: claimPayment at tDispute must revert; after tDispute succeeds
      await time.setNextBlockTimestamp(deadlines.tDispute);
      await expect(
        escrow.connect(seller).claimPayment(dealId)
      ).to.be.revertedWithCustomError(escrow, "DeadlineNotReached");

      await time.setNextBlockTimestamp(deadlines.tDispute + 1);
      await expect(escrow.connect(seller).claimPayment(dealId))
        .to.emit(escrow, "DealCompleted")
        .withArgs(dealId, seller.address, PRICE + DEPOSIT);
    });
  });

  describe("Golden Vectors — Fraud Proofs", function () {
    it("Vector 3 (fraud_leaf_n8): catches corrupted leaf chunk via disputeLeaf", async function () {
      const { escrow, seller, buyer } = await deployFixture();
      const { vec, dealId } = await createFromVector(
        escrow,
        seller,
        buyer.address,
        "fraud_leaf_n8"
      );
      const leaf = vec.fraudCase!.leafDispute!;

      await escrow.connect(buyer).fundDeal(dealId, { value: PRICE });
      await escrow.connect(seller).revealKey(dealId, vec.sessionKey);

      await expect(
        escrow
          .connect(buyer)
          .disputeLeaf(
            dealId,
            leaf.chunkIndex,
            leaf.cipherChunk,
            leaf.cipherLeafNode,
            leaf.chunkProof,
            leaf.treeProof
          )
      )
        .to.emit(escrow, "DealRefunded")
        .withArgs(dealId, buyer.address, PRICE + DEPOSIT, 3); // FraudType.LEAF

      const deal = await escrow.getDeal(dealId);
      expect(deal.state).to.equal(4); // REFUNDED
    });

    it("Vector 4 (fraud_internal_n8): passes root check, caught by disputeInternalNode(1)", async function () {
      const { escrow, seller, buyer } = await deployFixture();
      const { vec, dealId } = await createFromVector(
        escrow,
        seller,
        buyer.address,
        "fraud_internal_n8"
      );
      const internal = vec.fraudCase!.internalDispute!;

      await escrow.connect(buyer).fundDeal(dealId, { value: PRICE });
      await escrow.connect(seller).revealKey(dealId, vec.sessionKey);

      // Root was forged to equal d, so disputeRoot must revert
      await expect(
        escrow
          .connect(buyer)
          .disputeRoot(dealId, internal.cipherNodes[0], internal.parentProof)
      ).to.be.revertedWithCustomError(escrow, "NoFraudDetected");

      await expect(
        escrow
          .connect(buyer)
          .disputeInternalNode(
            dealId,
            internal.parentIndex,
            internal.cipherNodes,
            internal.parentProof,
            internal.leftProof,
            internal.rightProof
          )
      )
        .to.emit(escrow, "DealRefunded")
        .withArgs(dealId, buyer.address, PRICE + DEPOSIT, 2); // FraudType.INTERNAL
    });

    it("Vector 5 (fraud_root_n8): catches wrong root via disputeRoot", async function () {
      const { escrow, seller, buyer } = await deployFixture();
      const { vec, dealId } = await createFromVector(
        escrow,
        seller,
        buyer.address,
        "fraud_root_n8"
      );
      const rootCase = vec.fraudCase!.rootDispute!;

      await escrow.connect(buyer).fundDeal(dealId, { value: PRICE });
      await escrow.connect(seller).revealKey(dealId, vec.sessionKey);

      await expect(
        escrow
          .connect(buyer)
          .disputeRoot(dealId, rootCase.cipherRootNode, rootCase.treeProof)
      )
        .to.emit(escrow, "DealRefunded")
        .withArgs(dealId, buyer.address, PRICE + DEPOSIT, 1); // FraudType.ROOT
    });

    it("catches wrong chunk length on empty padding chunk via disputeLeaf", async function () {
      const { escrow, seller, buyer } = await deployFixture();
      const vec = getVector("multi_chunk_n8");

      // Replace padding chunk 7 (expected len = 0) with 4 encrypted bytes
      const key = vec.sessionKey;
      const mask = ethers.getBytes(
        ethers.solidityPackedKeccak256(
          ["bytes32", "uint8", "uint256", "uint256"],
          [key, 2, 7, 0]
        )
      );
      const fakePlain = new Uint8Array([1, 2, 3, 4]);
      const fakeCipher = ethers.hexlify(fakePlain.map((b, i) => b ^ mask[i]));

      const modifiedChunks: string[] = vec.bundle.encryptedChunks.slice();
      modifiedChunks[7] = fakeCipher;
      const chunkLeaves = modifiedChunks.map((c) => ethers.keccak256(c));
      const newChunksCipherRoot = buildMerkleTree(chunkLeaves).root;

      const deadlines = await futureDeadlines();
      await escrow.connect(seller).createDeal(
        {
          buyer: buyer.address,
          price: PRICE,
          expectedFileRoot: vec.expectedFileRoot,
          fileSize: vec.fileSize,
          numChunks: vec.numChunks,
          treeDepth: vec.treeDepth,
          chunksCipherRoot: newChunksCipherRoot,
          treeCipherRoot: vec.treeCipherRoot,
          keyHash: vec.keyHash,
          ...deadlines,
        },
        { value: DEPOSIT }
      );
      const dealId = await escrow.dealCount();

      await escrow.connect(buyer).fundDeal(dealId, { value: PRICE });
      await escrow.connect(seller).revealKey(dealId, key);

      await expect(
        escrow
          .connect(buyer)
          .disputeLeaf(
            dealId,
            7,
            fakeCipher,
            vec.bundle.encryptedTree[vec.numChunks + 7],
            buildPositionalProof(chunkLeaves, 7),
            buildPositionalProof(vec.bundle.encryptedTree, vec.numChunks + 7)
          )
      )
        .to.emit(escrow, "DealRefunded")
        .withArgs(dealId, buyer.address, PRICE + DEPOSIT, 3);
    });
  });

  describe("Security, Access Control & Timeout Boundaries", function () {
    it("enforces caller auth, exact price, and valid key preimage", async function () {
      const { escrow, seller, buyer, eve } = await deployFixture();
      const { vec, dealId } = await createFromVector(
        escrow,
        seller,
        buyer.address,
        "small_file_n1"
      );

      await expect(
        escrow.connect(eve).fundDeal(dealId, { value: PRICE })
      ).to.be.revertedWithCustomError(escrow, "UnauthorizedCaller");

      await expect(
        escrow.connect(buyer).fundDeal(dealId, { value: PRICE - 1n })
      ).to.be.revertedWithCustomError(escrow, "InvalidAmount");

      await escrow.connect(buyer).fundDeal(dealId, { value: PRICE });

      await expect(
        escrow.connect(eve).revealKey(dealId, vec.sessionKey)
      ).to.be.revertedWithCustomError(escrow, "UnauthorizedCaller");

      await expect(
        escrow.connect(seller).revealKey(dealId, ethers.ZeroHash)
      ).to.be.revertedWithCustomError(escrow, "InvalidKeyPreimage");
    });

    it("enforces tAccept boundary and cancelExpiredDeal", async function () {
      const { escrow, seller, buyer } = await deployFixture();
      const { deadlines, dealId } = await createFromVector(
        escrow,
        seller,
        buyer.address,
        "small_file_n1"
      );

      await time.setNextBlockTimestamp(deadlines.tAccept);
      await expect(
        escrow.connect(seller).cancelExpiredDeal(dealId)
      ).to.be.revertedWithCustomError(escrow, "DeadlineNotReached");

      await time.setNextBlockTimestamp(deadlines.tAccept + 1);
      await expect(
        escrow.connect(buyer).fundDeal(dealId, { value: PRICE })
      ).to.be.revertedWithCustomError(escrow, "DeadlineExceeded");

      await expect(escrow.connect(seller).cancelExpiredDeal(dealId))
        .to.emit(escrow, "DealCancelled")
        .withArgs(dealId, seller.address, DEPOSIT);

      const deal = await escrow.getDeal(dealId);
      expect(deal.state).to.equal(5); // CANCELLED
    });

    it("enforces tReveal boundary and refundAfterRevealTimeout", async function () {
      const { escrow, seller, buyer } = await deployFixture();
      const { vec, deadlines, dealId } = await createFromVector(
        escrow,
        seller,
        buyer.address,
        "small_file_n1"
      );

      await escrow.connect(buyer).fundDeal(dealId, { value: PRICE });

      await time.setNextBlockTimestamp(deadlines.tReveal);
      await expect(
        escrow.connect(buyer).refundAfterRevealTimeout(dealId)
      ).to.be.revertedWithCustomError(escrow, "DeadlineNotReached");

      await time.setNextBlockTimestamp(deadlines.tReveal + 1);
      await expect(
        escrow.connect(seller).revealKey(dealId, vec.sessionKey)
      ).to.be.revertedWithCustomError(escrow, "DeadlineExceeded");

      await expect(escrow.connect(buyer).refundAfterRevealTimeout(dealId))
        .to.emit(escrow, "DealRefunded")
        .withArgs(dealId, buyer.address, PRICE + DEPOSIT, 0); // FraudType.NONE
    });

    it("rejects invalid merkle proofs, invalid node indices, and expired disputes", async function () {
      const { escrow, seller, buyer } = await deployFixture();
      const { vec, deadlines, dealId } = await createFromVector(
        escrow,
        seller,
        buyer.address,
        "fraud_root_n8"
      );
      const rootCase = vec.fraudCase!.rootDispute!;

      await escrow.connect(buyer).fundDeal(dealId, { value: PRICE });
      await escrow.connect(seller).revealKey(dealId, vec.sessionKey);

      const badProof: string[] = rootCase.treeProof.slice();
      badProof[0] = "0x" + "11".repeat(32);
      await expect(
        escrow
          .connect(buyer)
          .disputeRoot(dealId, rootCase.cipherRootNode, badProof)
      ).to.be.revertedWithCustomError(escrow, "InvalidMerkleProof");

      await expect(
        escrow
          .connect(buyer)
          .disputeInternalNode(
            dealId,
            0,
            [ethers.ZeroHash, ethers.ZeroHash, ethers.ZeroHash],
            [],
            [],
            []
          )
      ).to.be.revertedWithCustomError(escrow, "InvalidNodeIndex");

      await expect(
        escrow
          .connect(buyer)
          .disputeLeaf(dealId, vec.numChunks, "0x", ethers.ZeroHash, [], [])
      ).to.be.revertedWithCustomError(escrow, "InvalidNodeIndex");

      await time.setNextBlockTimestamp(deadlines.tDispute + 1);
      await expect(
        escrow
          .connect(buyer)
          .disputeRoot(dealId, rootCase.cipherRootNode, rootCase.treeProof)
      ).to.be.revertedWithCustomError(escrow, "DeadlineExceeded");
    });
  });

  describe("Deferred payouts", function () {
    it("completes and cancels seller deals when a contract wallet rejects ETH", async function () {
      const { escrow, seller, buyer } = await deployFixture();
      const walletFactory = await ethers.getContractFactory(
        "RejectingWallet",
        seller
      );
      const wallet = await walletFactory.deploy();
      await wallet.waitForDeployment();
      const walletAddress = await wallet.getAddress();
      const escrowAddress = await escrow.getAddress();
      const vec = getVector("small_file_n1");

      const createDeal = async () => {
        const deadlines = await futureDeadlines();
        const data = escrow.interface.encodeFunctionData("createDeal", [
          {
            buyer: buyer.address,
            price: PRICE,
            expectedFileRoot: vec.expectedFileRoot,
            fileSize: vec.fileSize,
            numChunks: vec.numChunks,
            treeDepth: vec.treeDepth,
            chunksCipherRoot: vec.chunksCipherRoot,
            treeCipherRoot: vec.treeCipherRoot,
            keyHash: vec.keyHash,
            ...deadlines,
          },
        ]);
        await wallet
          .connect(seller)
          .execute(escrowAddress, data, { value: DEPOSIT });
        return { dealId: await escrow.dealCount(), deadlines };
      };

      const first = await createDeal();
      await escrow.connect(buyer).fundDeal(first.dealId, { value: PRICE });
      await wallet
        .connect(seller)
        .execute(
          escrowAddress,
          escrow.interface.encodeFunctionData("revealKey", [
            first.dealId,
            vec.sessionKey,
          ])
        );
      await expect(escrow.connect(buyer).confirmDelivery(first.dealId))
        .to.emit(escrow, "PayoutDeferred")
        .withArgs(walletAddress, PRICE + DEPOSIT);
      expect((await escrow.getDeal(first.dealId)).state).to.equal(3);

      const second = await createDeal();
      await time.setNextBlockTimestamp(second.deadlines.tAccept + 1);
      await expect(
        wallet
          .connect(seller)
          .execute(
            escrowAddress,
            escrow.interface.encodeFunctionData("cancelExpiredDeal", [
              second.dealId,
            ])
          )
      )
        .to.emit(escrow, "PayoutDeferred")
        .withArgs(walletAddress, DEPOSIT);
      expect((await escrow.getDeal(second.dealId)).state).to.equal(5);
      expect(await escrow.pendingWithdrawals(walletAddress)).to.equal(
        PRICE + 2n * DEPOSIT
      );

      await expect(
        escrow.connect(seller).withdrawDeferred(buyer.address)
      ).to.be.revertedWithCustomError(escrow, "InvalidAmount");
      await expect(
        wallet
          .connect(seller)
          .execute(
            escrowAddress,
            escrow.interface.encodeFunctionData("withdrawDeferred", [
              walletAddress,
            ])
          )
      ).to.be.revertedWith("wallet call failed");
      expect(await escrow.pendingWithdrawals(walletAddress)).to.equal(
        PRICE + 2n * DEPOSIT
      );

      const buyerBalance = await ethers.provider.getBalance(buyer.address);
      await expect(
        wallet
          .connect(seller)
          .execute(
            escrowAddress,
            escrow.interface.encodeFunctionData("withdrawDeferred", [
              buyer.address,
            ])
          )
      )
        .to.emit(escrow, "DeferredPayoutWithdrawn")
        .withArgs(walletAddress, buyer.address, PRICE + 2n * DEPOSIT);
      expect(await ethers.provider.getBalance(buyer.address)).to.equal(
        buyerBalance + PRICE + 2n * DEPOSIT
      );
      expect(await escrow.pendingWithdrawals(walletAddress)).to.equal(0);
      expect(await ethers.provider.getBalance(escrowAddress)).to.equal(0);
    });

    it("refunds a contract buyer after reveal timeout when it rejects ETH", async function () {
      const { escrow, seller, buyer } = await deployFixture();
      const walletFactory = await ethers.getContractFactory(
        "RejectingWallet",
        buyer
      );
      const wallet = await walletFactory.deploy();
      await wallet.waitForDeployment();
      const walletAddress = await wallet.getAddress();
      const escrowAddress = await escrow.getAddress();
      const vec = getVector("small_file_n1");
      const deadlines = await futureDeadlines();

      await escrow.connect(seller).createDeal(
        {
          buyer: walletAddress,
          price: PRICE,
          expectedFileRoot: vec.expectedFileRoot,
          fileSize: vec.fileSize,
          numChunks: vec.numChunks,
          treeDepth: vec.treeDepth,
          chunksCipherRoot: vec.chunksCipherRoot,
          treeCipherRoot: vec.treeCipherRoot,
          keyHash: vec.keyHash,
          ...deadlines,
        },
        { value: DEPOSIT }
      );
      const dealId = await escrow.dealCount();

      await wallet
        .connect(buyer)
        .execute(
          escrowAddress,
          escrow.interface.encodeFunctionData("fundDeal", [dealId]),
          { value: PRICE }
        );
      await time.setNextBlockTimestamp(deadlines.tReveal + 1);
      await expect(
        wallet
          .connect(buyer)
          .execute(
            escrowAddress,
            escrow.interface.encodeFunctionData("refundAfterRevealTimeout", [
              dealId,
            ])
          )
      )
        .to.emit(escrow, "PayoutDeferred")
        .withArgs(walletAddress, PRICE + DEPOSIT);
      expect((await escrow.getDeal(dealId)).state).to.equal(4);
      expect(await escrow.pendingWithdrawals(walletAddress)).to.equal(
        PRICE + DEPOSIT
      );

      await wallet
        .connect(buyer)
        .execute(
          escrowAddress,
          escrow.interface.encodeFunctionData("withdrawDeferred", [
            seller.address,
          ])
        );
      expect(await escrow.pendingWithdrawals(walletAddress)).to.equal(0);
      expect(await ethers.provider.getBalance(escrowAddress)).to.equal(0);
    });
  });
});

// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "@fairswap/shared/IFairSwapEscrow.sol";

/**
 * @title FairSwapEscrow
 * @notice FairSwap + Seller Bond escrow contract supporting O(log N) fraud proofs
 *         over a SHA-256 Merkle validity predicate V(m) and domain-separated
 *         XOR-Keccak256 encryption.
 */
contract FairSwapEscrow is IFairSwapEscrow {
    uint32 public constant override CHUNK_SIZE = 1024;
    uint8 private constant DOMAIN_NODE = 0x01;
    uint8 private constant DOMAIN_CHUNK = 0x02;

    uint256 public override dealCount;
    mapping(uint256 => Deal) private _deals;
    mapping(address => uint256) public pendingWithdrawals;

    event PayoutDeferred(address indexed payee, uint256 amount);
    event DeferredPayoutWithdrawn(address indexed payee, address indexed recipient, uint256 amount);

    uint256 private _lock = 1;

    error ReentrancyDetected();

    modifier nonReentrant() {
        if (_lock != 1) revert ReentrancyDetected();
        _lock = 2;
        _;
        _lock = 1;
    }

    function getDeal(uint256 dealId) external view override returns (Deal memory) {
        return _getDeal(dealId);
    }

    function createDeal(
        CreateDealParams calldata params
    ) external payable override returns (uint256 dealId) {
        if (params.buyer == address(0) || params.buyer == msg.sender) {
            revert InvalidAddress();
        }
        if (params.price == 0 || msg.value == 0) {
            revert InvalidAmount();
        }
        if (params.fileSize == 0 || params.treeDepth > 31) {
            revert InvalidFileParameters();
        }

        uint256 expectedChunks = uint256(1) << params.treeDepth;
        if (params.numChunks != expectedChunks) {
            revert InvalidFileParameters();
        }

        uint256 maxBytes = expectedChunks * CHUNK_SIZE;
        uint256 minBytes = params.treeDepth == 0
            ? 1
            : (expectedChunks >> 1) * CHUNK_SIZE + 1;
        if (params.fileSize < minBytes || params.fileSize > maxBytes) {
            revert InvalidFileParameters();
        }

        if (
            block.timestamp >= params.tAccept ||
            params.tAccept >= params.tReveal ||
            params.tReveal >= params.tDispute
        ) {
            revert InvalidDeadlines();
        }

        dealId = ++dealCount;
        _deals[dealId] = Deal({
            seller: msg.sender,
            buyer: params.buyer,
            price: params.price,
            sellerDeposit: msg.value,
            expectedFileRoot: params.expectedFileRoot,
            fileSize: params.fileSize,
            numChunks: params.numChunks,
            treeDepth: params.treeDepth,
            chunksCipherRoot: params.chunksCipherRoot,
            treeCipherRoot: params.treeCipherRoot,
            keyHash: params.keyHash,
            revealedKey: bytes32(0),
            tAccept: params.tAccept,
            tReveal: params.tReveal,
            tDispute: params.tDispute,
            state: DealState.CREATED
        });

        emit DealCreated(
            dealId,
            msg.sender,
            params.buyer,
            params.price,
            msg.value,
            params.expectedFileRoot,
            params.fileSize,
            params.numChunks
        );
    }

    function fundDeal(uint256 dealId) external payable override {
        Deal storage deal = _getDeal(dealId);
        if (msg.sender != deal.buyer) revert UnauthorizedCaller();
        if (deal.state != DealState.CREATED) {
            revert InvalidState(DealState.CREATED, deal.state);
        }
        if (block.timestamp > deal.tAccept) {
            revert DeadlineExceeded(deal.tAccept, block.timestamp);
        }
        if (msg.value != deal.price) revert InvalidAmount();

        deal.state = DealState.FUNDED;
        emit DealFunded(dealId, msg.sender, msg.value);
    }

    function revealKey(uint256 dealId, bytes32 key) external override {
        Deal storage deal = _getDeal(dealId);
        if (msg.sender != deal.seller) revert UnauthorizedCaller();
        if (deal.state != DealState.FUNDED) {
            revert InvalidState(DealState.FUNDED, deal.state);
        }
        if (block.timestamp > deal.tReveal) {
            revert DeadlineExceeded(deal.tReveal, block.timestamp);
        }
        if (keccak256(abi.encodePacked(key)) != deal.keyHash) {
            revert InvalidKeyPreimage();
        }

        deal.revealedKey = key;
        deal.state = DealState.KEY_REVEALED;
        emit KeyRevealed(dealId, key);
    }

    function confirmDelivery(uint256 dealId) external override nonReentrant {
        Deal storage deal = _getDeal(dealId);
        if (msg.sender != deal.buyer) revert UnauthorizedCaller();
        if (deal.state != DealState.KEY_REVEALED) {
            revert InvalidState(DealState.KEY_REVEALED, deal.state);
        }
        _completeDeal(deal, dealId);
    }

    function claimPayment(uint256 dealId) external override nonReentrant {
        Deal storage deal = _getDeal(dealId);
        if (msg.sender != deal.seller) revert UnauthorizedCaller();
        if (deal.state != DealState.KEY_REVEALED) {
            revert InvalidState(DealState.KEY_REVEALED, deal.state);
        }
        if (block.timestamp <= deal.tDispute) {
            revert DeadlineNotReached(deal.tDispute, block.timestamp);
        }
        _completeDeal(deal, dealId);
    }

    function cancelExpiredDeal(uint256 dealId) external override nonReentrant {
        Deal storage deal = _getDeal(dealId);
        if (msg.sender != deal.seller) revert UnauthorizedCaller();
        if (deal.state != DealState.CREATED) {
            revert InvalidState(DealState.CREATED, deal.state);
        }
        if (block.timestamp <= deal.tAccept) {
            revert DeadlineNotReached(deal.tAccept, block.timestamp);
        }

        deal.state = DealState.CANCELLED;
        uint256 payout = deal.sellerDeposit;
        _payOrDefer(deal.seller, payout);
        emit DealCancelled(dealId, deal.seller, payout);
    }

    function refundAfterRevealTimeout(uint256 dealId) external override nonReentrant {
        Deal storage deal = _getDeal(dealId);
        if (msg.sender != deal.buyer) revert UnauthorizedCaller();
        if (deal.state != DealState.FUNDED) {
            revert InvalidState(DealState.FUNDED, deal.state);
        }
        if (block.timestamp <= deal.tReveal) {
            revert DeadlineNotReached(deal.tReveal, block.timestamp);
        }

        _slashAndRefund(deal, dealId, FraudType.NONE);
    }

    function disputeRoot(
        uint256 dealId,
        bytes32 cipherRootNode,
        bytes32[] calldata treeProof
    ) external override nonReentrant {
        Deal storage deal = _requireDisputable(dealId);
        if (
            !_verifyPositionalMerkleProof(
                deal.treeCipherRoot,
                cipherRootNode,
                1,
                treeProof,
                deal.treeDepth + 1
            )
        ) {
            revert InvalidMerkleProof();
        }

        bytes32 x1 = _decryptTreeNode(deal.revealedKey, 1, cipherRootNode);
        if (x1 == deal.expectedFileRoot) revert NoFraudDetected();

        _slashAndRefund(deal, dealId, FraudType.ROOT);
    }

    function disputeInternalNode(
        uint256 dealId,
        uint256 parentIndex,
        bytes32[3] calldata cipherNodes,
        bytes32[] calldata parentProof,
        bytes32[] calldata leftProof,
        bytes32[] calldata rightProof
    ) external override nonReentrant {
        Deal storage deal = _requireDisputable(dealId);
        if (parentIndex == 0 || parentIndex >= deal.numChunks) {
            revert InvalidNodeIndex();
        }

        _verifyInternalProofs(
            deal.treeCipherRoot,
            deal.treeDepth + 1,
            parentIndex,
            cipherNodes,
            parentProof,
            leftProof,
            rightProof
        );

        bytes32 key = deal.revealedKey;
        bytes32 xp = _decryptTreeNode(key, parentIndex, cipherNodes[0]);
        bytes32 xl = _decryptTreeNode(key, 2 * parentIndex, cipherNodes[1]);
        bytes32 xr = _decryptTreeNode(
            key,
            2 * parentIndex + 1,
            cipherNodes[2]
        );

        if (sha256(abi.encodePacked(xl, xr)) == xp) {
            revert NoFraudDetected();
        }

        _slashAndRefund(deal, dealId, FraudType.INTERNAL);
    }

    function disputeLeaf(
        uint256 dealId,
        uint256 chunkIndex,
        bytes calldata cipherChunk,
        bytes32 cipherLeafNode,
        bytes32[] calldata chunkProof,
        bytes32[] calldata treeProof
    ) external override nonReentrant {
        Deal storage deal = _requireDisputable(dealId);
        if (chunkIndex >= deal.numChunks) revert InvalidNodeIndex();

        if (
            !_verifyPositionalMerkleProof(
                deal.chunksCipherRoot,
                keccak256(cipherChunk),
                chunkIndex,
                chunkProof,
                deal.treeDepth
            )
        ) {
            revert InvalidMerkleProof();
        }

        uint256 leafNodeIndex = uint256(deal.numChunks) + chunkIndex;
        if (
            !_verifyPositionalMerkleProof(
                deal.treeCipherRoot,
                cipherLeafNode,
                leafNodeIndex,
                treeProof,
                deal.treeDepth + 1
            )
        ) {
            revert InvalidMerkleProof();
        }

        bytes32 key = deal.revealedKey;
        bytes memory plainChunk = _decryptChunk(key, chunkIndex, cipherChunk);
        bytes32 xLeaf = _decryptTreeNode(key, leafNodeIndex, cipherLeafNode);

        if (
            plainChunk.length == _expectedChunkLen(deal.fileSize, chunkIndex) &&
            sha256(plainChunk) == xLeaf
        ) {
            revert NoFraudDetected();
        }

        _slashAndRefund(deal, dealId, FraudType.LEAF);
    }

    // --- Internal Helpers ---

    function _getDeal(uint256 dealId) internal view returns (Deal storage) {
        if (dealId == 0 || dealId > dealCount) revert InvalidDealId();
        return _deals[dealId];
    }

    function _requireDisputable(
        uint256 dealId
    ) internal view returns (Deal storage deal) {
        deal = _getDeal(dealId);
        if (msg.sender != deal.buyer) revert UnauthorizedCaller();
        if (deal.state != DealState.KEY_REVEALED) {
            revert InvalidState(DealState.KEY_REVEALED, deal.state);
        }
        if (block.timestamp > deal.tDispute) {
            revert DeadlineExceeded(deal.tDispute, block.timestamp);
        }
    }

    function _completeDeal(Deal storage deal, uint256 dealId) internal {
        deal.state = DealState.COMPLETED;
        uint256 payout = deal.price + deal.sellerDeposit;
        _payOrDefer(deal.seller, payout);
        emit DealCompleted(dealId, deal.seller, payout);
    }

    function _slashAndRefund(
        Deal storage deal,
        uint256 dealId,
        FraudType fraudType
    ) internal {
        deal.state = DealState.REFUNDED;
        uint256 payout = deal.price + deal.sellerDeposit;
        _payOrDefer(deal.buyer, payout);
        emit DealRefunded(dealId, deal.buyer, payout, fraudType);
    }

    function withdrawDeferred(address payable recipient) external nonReentrant {
        if (recipient == address(0)) revert InvalidAddress();
        uint256 amount = pendingWithdrawals[msg.sender];
        if (amount == 0) revert InvalidAmount();

        pendingWithdrawals[msg.sender] = 0;
        (bool success, ) = recipient.call{value: amount}("");
        if (!success) revert TransferFailed();
        emit DeferredPayoutWithdrawn(msg.sender, recipient, amount);
    }

    function _payOrDefer(address payee, uint256 amount) internal {
        (bool success, ) = payee.call{value: amount, gas: 30_000}("");
        if (!success) {
            pendingWithdrawals[payee] += amount;
            emit PayoutDeferred(payee, amount);
        }
    }

    function _verifyInternalProofs(
        bytes32 treeRoot,
        uint8 depth,
        uint256 parentIndex,
        bytes32[3] calldata cipherNodes,
        bytes32[] calldata parentProof,
        bytes32[] calldata leftProof,
        bytes32[] calldata rightProof
    ) internal pure {
        if (
            !_verifyPositionalMerkleProof(
                treeRoot,
                cipherNodes[0],
                parentIndex,
                parentProof,
                depth
            ) ||
            !_verifyPositionalMerkleProof(
                treeRoot,
                cipherNodes[1],
                2 * parentIndex,
                leftProof,
                depth
            ) ||
            !_verifyPositionalMerkleProof(
                treeRoot,
                cipherNodes[2],
                2 * parentIndex + 1,
                rightProof,
                depth
            )
        ) {
            revert InvalidMerkleProof();
        }
    }

    function _verifyPositionalMerkleProof(
        bytes32 root,
        bytes32 leaf,
        uint256 index,
        bytes32[] calldata proof,
        uint8 depth
    ) internal pure returns (bool) {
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
    }

    function _expectedChunkLen(
        uint64 fileSize,
        uint256 chunkIndex
    ) internal pure returns (uint256) {
        uint256 start = chunkIndex * CHUNK_SIZE;
        if (start >= fileSize) return 0;
        uint256 remaining = fileSize - start;
        return remaining >= CHUNK_SIZE ? CHUNK_SIZE : remaining;
    }

    function _decryptTreeNode(
        bytes32 key,
        uint256 nodeIndex,
        bytes32 cipherNode
    ) internal pure returns (bytes32) {
        bytes32 mask = keccak256(abi.encodePacked(key, DOMAIN_NODE, nodeIndex));
        return cipherNode ^ mask;
    }

    function _decryptChunk(
        bytes32 key,
        uint256 chunkIndex,
        bytes calldata cipherChunk
    ) internal pure returns (bytes memory plain) {
        uint256 len = cipherChunk.length;
        if (len == 0) {
            return new bytes(0);
        }
        plain = new bytes(len);
        uint256 numBlocks = (len + 31) / 32;
        for (uint256 b = 0; b < numBlocks; b++) {
            bytes32 mask = keccak256(
                abi.encodePacked(key, DOMAIN_CHUNK, chunkIndex, b)
            );
            uint256 offset = b * 32;
            uint256 remaining = len - offset;
            uint256 blockLen = remaining >= 32 ? 32 : remaining;
            for (uint256 j = 0; j < blockLen; j++) {
                plain[offset + j] = cipherChunk[offset + j] ^ mask[j];
            }
        }
    }
}

// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title IFairSwapEscrow
 * @notice Giao diện Smart Contract chuẩn (đóng băng tại Pha 0) cho hệ thống
 *         mua bán tệp tin số theo giao thức FairSwap + Seller Bond.
 */
interface IFairSwapEscrow {
    enum DealState {
        CREATED,
        FUNDED,
        KEY_REVEALED,
        COMPLETED,
        REFUNDED,
        CANCELLED
    }

    enum FraudType {
        NONE,
        ROOT,
        INTERNAL,
        LEAF
    }

    struct Deal {
        address seller;
        address buyer;
        uint256 price;
        uint256 sellerDeposit;
        bytes32 expectedFileRoot;
        uint64 fileSize;
        uint32 numChunks;
        uint8 treeDepth;
        bytes32 chunksCipherRoot;
        bytes32 treeCipherRoot;
        bytes32 keyHash;
        bytes32 revealedKey;
        uint64 tAccept;
        uint64 tReveal;
        uint64 tDispute;
        DealState state;
    }

    struct CreateDealParams {
        address buyer;
        uint256 price;
        bytes32 expectedFileRoot;
        uint64 fileSize;
        uint32 numChunks;
        uint8 treeDepth;
        bytes32 chunksCipherRoot;
        bytes32 treeCipherRoot;
        bytes32 keyHash;
        uint64 tAccept;
        uint64 tReveal;
        uint64 tDispute;
    }

    // --- Custom Errors ---
    error InvalidDealId();
    error InvalidAddress();
    error InvalidAmount();
    error InvalidFileParameters();
    error InvalidDeadlines();
    error InvalidState(DealState expected, DealState actual);
    error UnauthorizedCaller();
    error DeadlineExceeded(uint64 deadline, uint256 currentTimestamp);
    error DeadlineNotReached(uint64 deadline, uint256 currentTimestamp);
    error InvalidKeyPreimage();
    error InvalidMerkleProof();
    error InvalidNodeIndex();
    error NoFraudDetected();
    error TransferFailed();

    // --- Events ---
    event DealCreated(
        uint256 indexed dealId,
        address indexed seller,
        address indexed buyer,
        uint256 price,
        uint256 sellerDeposit,
        bytes32 expectedFileRoot,
        uint64 fileSize,
        uint32 numChunks
    );

    event DealFunded(uint256 indexed dealId, address indexed buyer, uint256 price);

    event KeyRevealed(uint256 indexed dealId, bytes32 key);

    event DealCompleted(uint256 indexed dealId, address indexed seller, uint256 payout);

    event DealRefunded(
        uint256 indexed dealId,
        address indexed buyer,
        uint256 payout,
        FraudType fraudType
    );

    event DealCancelled(uint256 indexed dealId, address indexed seller, uint256 returnedDeposit);

    // --- Read Functions ---
    function CHUNK_SIZE() external pure returns (uint32);

    function dealCount() external view returns (uint256);

    function getDeal(uint256 dealId) external view returns (Deal memory);

    // --- Lifecycle Functions ---
    function createDeal(CreateDealParams calldata params) external payable returns (uint256 dealId);

    function fundDeal(uint256 dealId) external payable;

    function revealKey(uint256 dealId, bytes32 key) external;

    function confirmDelivery(uint256 dealId) external;

    function claimPayment(uint256 dealId) external;

    function cancelExpiredDeal(uint256 dealId) external;

    function refundAfterRevealTimeout(uint256 dealId) external;

    // --- O(log N) Fraud Proof Functions ---
    function disputeRoot(
        uint256 dealId,
        bytes32 cipherRootNode,
        bytes32[] calldata treeProof
    ) external;

    function disputeInternalNode(
        uint256 dealId,
        uint256 parentIndex,
        bytes32[3] calldata cipherNodes,
        bytes32[] calldata parentProof,
        bytes32[] calldata leftProof,
        bytes32[] calldata rightProof
    ) external;

    function disputeLeaf(
        uint256 dealId,
        uint256 chunkIndex,
        bytes calldata cipherChunk,
        bytes32 cipherLeafNode,
        bytes32[] calldata chunkProof,
        bytes32[] calldata treeProof
    ) external;
}

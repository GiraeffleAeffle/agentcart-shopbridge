// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Shared rail bitmask flags advertised on-chain by V3 merchants.
library V3RailFlags {
    uint32 internal constant STRIPE_MPP = 1 << 0;
    uint32 internal constant X402_BASE = 1 << 1;
    uint32 internal constant TEMPO_MPP = 1 << 2;
    uint32 internal constant UCP = 1 << 3;
    uint32 internal constant ACP = 1 << 4;
    uint32 internal constant ESCROW_ENABLED = 1 << 5;
}

interface IMerchantRegistryV3 {
    enum RecordStatus {
        None,
        Active,
        Suspended,
        Revoked
    }

    struct Entity {
        address primaryAdmin;
        uint64 createdAt;
        uint64 quarantinedUntil;
        bool banned;
        uint32 activeRecordCount;
        uint256 erc8004AgentId;
    }

    struct MerchantRecord {
        bytes32 entityId;
        address controller;
        bytes32 domainHash;
        bytes32 manifestHash;
        uint32 railMask;
        uint64 updatedAt;
        uint64 admissionExpiresAt;
        uint64 generation;
        uint16 admittedThreshold;
        RecordStatus status;
    }

    function stakingModule() external view returns (address);
    function writesPaused() external view returns (bool);
    function attestationThreshold() external view returns (uint16);
    function isActiveValidator(address account) external view returns (bool);
    function validatorEpoch(address account) external view returns (uint64);

    function entity(bytes32 entityId) external view returns (Entity memory);
    function record(bytes32 recordId) external view returns (MerchantRecord memory);
    function recordURI(bytes32 recordId) external view returns (string memory);
    function activeRecordForDomain(bytes32 domainHash) external view returns (bytes32);

    function isEligible(bytes32 recordId) external view returns (bool);
    function hasRecordEligibility(bytes32 recordId) external view returns (bool);

    function indexedRecordCount() external view returns (uint256);
    function indexedRecordIdAt(uint256 index) external view returns (bytes32);
    function pruneIneligible(bytes32 recordId) external;
    function refreshIndexedRecord(bytes32 recordId) external;

    // Hooks callable only by stakingModule
    function setEntityQuarantine(bytes32 entityId, uint64 untilTimestamp, bytes32 caseId) external;
    function clearEntityQuarantine(bytes32 entityId, bytes32 caseId) external;
    function banEntity(bytes32 entityId, bytes32 caseId) external;
}

interface IMerchantStakingAndDisputesV3 {
    enum ChallengeState {
        None,
        Open,
        Quarantined,
        RuledSlash,
        RuledReject,
        Appealed,
        FinalizedSlash,
        FinalizedReject
    }

    struct EntityVault {
        address depositor;
        uint256 bonded;
        uint64 exitRequestedAt;
        uint64 exitAvailableAt;
        uint64 firstFulfilledAt;
        uint64 strikeWindowStart;
        uint32 openChallenges;
        uint32 fulfilledEscrows;
        uint32 lostEscrows;
        uint16 recentStrikes;
    }

    struct Challenge {
        bytes32 entityId;
        bytes32 recordId;
        address challenger;
        address victim;
        uint256 challengerBond;
        uint256 claimedLoss;
        uint256 approvedLoss;
        bytes32 receiptHash;
        bytes32 evidenceHash;
        uint64 createdAt;
        uint64 appealDeadline;
        ChallengeState state;
    }

    function hasRequiredBond(bytes32 entityId) external view returns (bool);
    function entityTrustStats(bytes32 entityId)
        external
        view
        returns (uint256 bonded, uint32 fulfilledEscrows, uint32 lostEscrows, uint64 firstFulfilledAt);

    function recordFulfilledEscrow(bytes32 entityId) external;
    function recordEscrowStrike(bytes32 entityId, bytes32 escrowId) external;
}

interface IOrderEscrowV3 {
    enum EscrowState {
        None,
        Funded,
        Shipped,
        Disputed,
        Released,
        Refunded
    }

    struct EscrowParams {
        bytes32 recordId;
        bytes32 orderHash;
        address token;
        address buyer;
        address merchantPayout;
        uint256 amount;
        uint64 shipByDeadline;
    }

    struct EscrowOrder {
        bytes32 entityId;
        bytes32 recordId;
        bytes32 orderHash;
        address token;
        address buyer;
        address merchantPayout;
        uint256 totalAmount;
        uint256 remainingAmount;
        uint256 buyerDisputeBond;
        uint16 protocolFeeBps;
        uint16 upfrontBps;
        uint64 shipByDeadline;
        uint64 releaseAt;
        uint64 holdWindow;
        bytes32 trackingCommitment;
        EscrowState state;
    }

    function activeEscrowCount(bytes32 entityId) external view returns (uint32);
    function merchantTier(bytes32 entityId) external view returns (uint8 tier, uint16 upfrontBps, uint64 holdWindow);
}

interface IDiscoveryIndexV3 {
    struct BucketState {
        bytes32 manifestHash;
        bytes32 bucketSetHash;
        uint64 generation;
        uint32 railMask;
        uint8 bucketCount;
    }

    function registry() external view returns (address);
    function bucketCount(bytes32 bucketHash) external view returns (uint256);
    function bucketEntryAt(bytes32 bucketHash, uint256 index)
        external
        view
        returns (bytes32 recordId, uint64 generation, uint32 railMask);
    function isCurrent(bytes32 recordId) external view returns (bool);
    function prune(bytes32 recordId) external;
}

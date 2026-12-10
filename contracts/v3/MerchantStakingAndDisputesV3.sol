// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IMerchantRegistryV3, IMerchantStakingAndDisputesV3, IOrderEscrowV3} from "./interfaces/IV3Types.sol";
import {SafeERC20Transfer} from "./internal/SafeERC20Transfer.sol";

/// @notice Layer 1 entity bond vault, permissionless bonded challenger court,
/// objective escrow strike quarantine, and anti-collusion pull-based slashing.
contract MerchantStakingAndDisputesV3 is IMerchantStakingAndDisputesV3 {
    error ZeroAddress();
    error NotOwner();
    error NotPendingOwner();
    error NotValidator();
    error NotEscrowModule();
    error EscrowModuleAlreadySet();
    error NotVaultAuthority();
    error NotAuthorizedAppellant();
    error InvalidParameter();
    error Reentrancy();
    error BondBelowMinimum(uint256 amount, uint256 minimum);
    error EntityBanned();
    error RecordNotFound();
    error ExitBlockedByOpenChallenges(uint32 openChallenges);
    error ExitBlockedByActiveEscrows(uint32 activeEscrows);
    error ExitNotRequested();
    error ExitAlreadyRequested();
    error ExitNotReady(uint64 availableAt);
    error InvalidChallengeState(ChallengeState current);
    error AlreadyVoted();
    error AppealWindowClosed();
    error AppealWindowOpen(uint64 deadline);
    error NothingToClaim();
    error GovernanceActionNotReady(bytes32 actionHash, uint64 readyAt);
    error GovernanceActionExpired(bytes32 actionHash);
    error GovernanceActionAlreadyScheduled(bytes32 actionHash);

    uint64 public constant EXIT_DELAY = 30 days;
    uint64 public constant APPEAL_WINDOW = 3 days;
    uint64 public constant QUARANTINE_DURATION = 3 days;
    uint64 public constant STRIKE_WINDOW = 14 days;
    uint16 public constant STRIKE_QUARANTINE_THRESHOLD = 2;
    uint16 public constant FAST_QUARANTINE_QUORUM = 2;
    uint64 public constant GOVERNANCE_DELAY = 48 hours;
    uint64 public constant GOVERNANCE_EXPIRY = 14 days;

    uint16 public constant VICTIM_CAP_BPS = 6000;       // Up to 60% of slashed bond to victim
    uint16 public constant CHALLENGER_BOUNTY_BPS = 2500; // 25% of slashed bond to challenger
    uint16 public constant ARBITER_SLASH_FEE_BPS = 1000; // 10% capped arbiter fee (remainder -> treasury)
    uint16 public constant REJECT_MERCHANT_BPS = 7000;   // 70% of frivolous challenger bond to target merchant

    bytes32 private constant CHALLENGE_DOMAIN = keccak256("AGENTCART_V3_CHALLENGE");
    bytes32 private constant VOTE_QUARANTINE = keccak256("AGENTCART_V3_VOTE_QUARANTINE");
    bytes32 private constant VOTE_RULING = keccak256("AGENTCART_V3_VOTE_RULING");
    bytes32 private constant VOTE_APPEAL = keccak256("AGENTCART_V3_VOTE_APPEAL");
    bytes32 private constant GOV_ESCROW = keccak256("AGENTCART_V3_STAKING_GOV_ESCROW");
    bytes32 private constant GOV_PARAMS = keccak256("AGENTCART_V3_STAKING_GOV_PARAMS");
    bytes32 private constant GOV_TREASURY = keccak256("AGENTCART_V3_STAKING_GOV_TREASURY");

    IMerchantRegistryV3 public immutable registry;
    address public immutable bondToken;

    address public owner;
    address public pendingOwner;
    address public escrowModule;
    address public insuranceTreasury;

    uint256 public minEntityBond;
    uint256 public challengerBondAmount;
    uint64 private _challengeNonce;
    uint256 private _locked = 1;

    mapping(bytes32 => uint64) public governanceActionReadyAt;
    mapping(bytes32 => EntityVault) private _vaults;
    mapping(bytes32 => Challenge) private _challenges;
    mapping(address => uint256) public claimablePayouts;

    mapping(bytes32 => address[]) private _voteVoters;
    mapping(bytes32 => mapping(address => uint64)) private _voteEpoch;
    mapping(bytes32 => address[]) private _rulingArbiters;

    event EscrowModuleSet(address indexed module);
    event InsuranceTreasurySet(address indexed treasury);
    event BondParamsSet(uint256 minEntityBond, uint256 challengerBondAmount);
    event GovernanceActionScheduled(bytes32 indexed actionHash, uint64 readyAt);
    event GovernanceActionCanceled(bytes32 indexed actionHash);
    event OwnershipTransferStarted(address indexed previousOwner, address indexed newOwner);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    event BondDeposited(bytes32 indexed entityId, address indexed sender, uint256 amount, uint256 totalBonded);
    event ExitRequested(bytes32 indexed entityId, uint64 availableAt);
    event ExitCanceled(bytes32 indexed entityId);
    event BondWithdrawn(bytes32 indexed entityId, address indexed recipient, uint256 amount);

    event EscrowFulfilledRecorded(bytes32 indexed entityId, uint32 fulfilledEscrows);
    event EscrowStrikeRecorded(bytes32 indexed entityId, bytes32 indexed escrowId, uint32 lostEscrows, uint16 recentStrikes);

    event ChallengeOpened(
        bytes32 indexed challengeId,
        bytes32 indexed entityId,
        bytes32 indexed recordId,
        address challenger,
        address victim,
        uint256 claimedLoss,
        bytes32 receiptHash,
        bytes32 evidenceHash,
        string evidenceURI
    );
    event FastQuarantineVoted(bytes32 indexed challengeId, address indexed validator, uint256 votes);
    event ChallengeRulingVoted(
        bytes32 indexed challengeId,
        address indexed validator,
        bool upholdSlash,
        uint256 approvedLoss,
        uint256 votes
    );
    event ChallengeRuled(bytes32 indexed challengeId, ChallengeState state, uint256 approvedLoss, uint64 appealDeadline);
    event ChallengeAppealed(
        bytes32 indexed challengeId,
        address indexed appellant,
        bytes32 appealEvidenceHash,
        string appealEvidenceURI
    );
    event ChallengeFinalized(
        bytes32 indexed challengeId,
        bytes32 indexed entityId,
        bool slashed,
        uint256 slashedAmount,
        uint256 victimPayout,
        uint256 challengerPayout
    );
    event PayoutCredited(address indexed account, uint256 amount);
    event PayoutClaimed(address indexed account, address indexed recipient, uint256 amount);

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier onlyValidator() {
        if (!registry.isActiveValidator(msg.sender)) revert NotValidator();
        _;
    }

    modifier onlyEscrowModule() {
        if (escrowModule == address(0) || msg.sender != escrowModule) revert NotEscrowModule();
        _;
    }

    modifier nonReentrant() {
        if (_locked != 1) revert Reentrancy();
        _locked = 2;
        _;
        _locked = 1;
    }

    constructor(
        address initialOwner,
        address registryAddress,
        address bondTokenAddress,
        address insuranceTreasuryAddress,
        uint256 initialMinEntityBond,
        uint256 initialChallengerBond
    ) {
        if (
            initialOwner == address(0) || registryAddress == address(0) || bondTokenAddress == address(0)
                || insuranceTreasuryAddress == address(0)
        ) revert ZeroAddress();
        if (initialMinEntityBond == 0 || initialChallengerBond == 0) revert InvalidParameter();

        owner = initialOwner;
        registry = IMerchantRegistryV3(registryAddress);
        bondToken = bondTokenAddress;
        insuranceTreasury = insuranceTreasuryAddress;
        minEntityBond = initialMinEntityBond;
        challengerBondAmount = initialChallengerBond;
    }

    // -------------------------------------------------------------------------
    // Views
    // -------------------------------------------------------------------------

    function vault(bytes32 entityId) external view returns (EntityVault memory) {
        return _vaults[entityId];
    }

    function challenge(bytes32 challengeId) external view returns (Challenge memory) {
        return _challenges[challengeId];
    }

    function hasRequiredBond(bytes32 entityId) external view override returns (bool) {
        EntityVault storage v = _vaults[entityId];
        if (v.exitRequestedAt != 0) return false;
        return v.bonded >= minEntityBond;
    }

    function entityTrustStats(bytes32 entityId)
        external
        view
        override
        returns (uint256 bonded, uint32 fulfilledEscrows, uint32 lostEscrows, uint64 firstFulfilledAt)
    {
        EntityVault storage v = _vaults[entityId];
        return (v.bonded, v.fulfilledEscrows, v.lostEscrows, v.firstFulfilledAt);
    }

    // -------------------------------------------------------------------------
    // Entity Bond Vault
    // -------------------------------------------------------------------------

    function depositBond(bytes32 entityId, uint256 amount) external nonReentrant {
        if (entityId == bytes32(0) || amount == 0) revert InvalidParameter();
        if (registry.entity(entityId).banned) revert EntityBanned();

        EntityVault storage v = _vaults[entityId];
        if (v.depositor == address(0)) {
            if (amount < minEntityBond) revert BondBelowMinimum(amount, minEntityBond);
            v.depositor = msg.sender;
        }
        SafeERC20Transfer.safeTransferFromExact(bondToken, msg.sender, address(this), amount);
        v.bonded += amount;

        emit BondDeposited(entityId, msg.sender, amount, v.bonded);
    }

    function requestExit(bytes32 entityId) external {
        EntityVault storage v = _vaults[entityId];
        if (v.depositor == address(0) || msg.sender != v.depositor) revert NotVaultAuthority();
        if (registry.entity(entityId).banned) revert EntityBanned();
        if (v.exitRequestedAt != 0) revert ExitAlreadyRequested();
        if (v.openChallenges != 0) revert ExitBlockedByOpenChallenges(v.openChallenges);
        uint32 escrows = _activeEscrows(entityId);
        if (escrows != 0) revert ExitBlockedByActiveEscrows(escrows);

        uint64 availableAt = uint64(block.timestamp) + EXIT_DELAY;
        v.exitRequestedAt = uint64(block.timestamp);
        v.exitAvailableAt = availableAt;
        emit ExitRequested(entityId, availableAt);
    }

    function cancelExit(bytes32 entityId) external {
        EntityVault storage v = _vaults[entityId];
        if (v.depositor == address(0) || msg.sender != v.depositor) revert NotVaultAuthority();
        if (v.exitRequestedAt == 0) revert ExitNotRequested();
        v.exitRequestedAt = 0;
        v.exitAvailableAt = 0;
        emit ExitCanceled(entityId);
    }

    function withdrawBond(bytes32 entityId, address recipient) external nonReentrant {
        if (recipient == address(0)) revert ZeroAddress();
        EntityVault storage v = _vaults[entityId];
        if (v.depositor == address(0) || msg.sender != v.depositor) revert NotVaultAuthority();
        if (registry.entity(entityId).banned) revert EntityBanned();
        if (v.exitRequestedAt == 0) revert ExitNotRequested();
        if (block.timestamp < v.exitAvailableAt) revert ExitNotReady(v.exitAvailableAt);
        if (v.openChallenges != 0) revert ExitBlockedByOpenChallenges(v.openChallenges);
        uint32 escrows = _activeEscrows(entityId);
        if (escrows != 0) revert ExitBlockedByActiveEscrows(escrows);

        uint256 amount = v.bonded;
        v.bonded = 0;
        v.exitRequestedAt = 0;
        v.exitAvailableAt = 0;

        if (!SafeERC20Transfer.tryTransfer(bondToken, recipient, amount)) {
            _credit(recipient, amount);
        }
        emit BondWithdrawn(entityId, recipient, amount);
    }

    // -------------------------------------------------------------------------
    // Objective Escrow Integration
    // -------------------------------------------------------------------------

    function recordFulfilledEscrow(bytes32 entityId) external override onlyEscrowModule {
        EntityVault storage v = _vaults[entityId];
        if (v.firstFulfilledAt == 0) {
            v.firstFulfilledAt = uint64(block.timestamp);
        }
        v.fulfilledEscrows += 1;
        emit EscrowFulfilledRecorded(entityId, v.fulfilledEscrows);
    }

    function recordEscrowStrike(bytes32 entityId, bytes32 escrowId) external override onlyEscrowModule {
        EntityVault storage v = _vaults[entityId];
        v.lostEscrows += 1;
        if (v.strikeWindowStart == 0 || block.timestamp > v.strikeWindowStart + STRIKE_WINDOW) {
            v.strikeWindowStart = uint64(block.timestamp);
            v.recentStrikes = 1;
        } else {
            v.recentStrikes += 1;
        }
        emit EscrowStrikeRecorded(entityId, escrowId, v.lostEscrows, v.recentStrikes);

        if (v.recentStrikes >= STRIKE_QUARANTINE_THRESHOLD) {
            registry.setEntityQuarantine(entityId, uint64(block.timestamp) + QUARANTINE_DURATION, escrowId);
        }
    }

    // -------------------------------------------------------------------------
    // Permissionless Bonded Challenger Court
    // -------------------------------------------------------------------------

    function openChallenge(
        bytes32 recordId,
        address victim,
        uint256 claimedLoss,
        bytes32 receiptHash,
        bytes32 evidenceHash,
        string calldata evidenceURI
    ) external nonReentrant returns (bytes32 challengeId) {
        if (recordId == bytes32(0) || claimedLoss == 0 || receiptHash == bytes32(0) || evidenceHash == bytes32(0)) {
            revert InvalidParameter();
        }
        IMerchantRegistryV3.MerchantRecord memory rec = registry.record(recordId);
        if (rec.status == IMerchantRegistryV3.RecordStatus.None) revert RecordNotFound();
        if (registry.entity(rec.entityId).banned) revert EntityBanned();

        uint256 bond = challengerBondAmount;
        SafeERC20Transfer.safeTransferFromExact(bondToken, msg.sender, address(this), bond);

        challengeId = keccak256(abi.encode(CHALLENGE_DOMAIN, block.chainid, address(this), recordId, ++_challengeNonce));
        _challenges[challengeId] = Challenge({
            entityId: rec.entityId,
            recordId: recordId,
            challenger: msg.sender,
            victim: victim,
            challengerBond: bond,
            claimedLoss: claimedLoss,
            approvedLoss: 0,
            receiptHash: receiptHash,
            evidenceHash: evidenceHash,
            createdAt: uint64(block.timestamp),
            appealDeadline: 0,
            state: ChallengeState.Open
        });
        _vaults[rec.entityId].openChallenges += 1;

        emit ChallengeOpened(
            challengeId, rec.entityId, recordId, msg.sender, victim, claimedLoss, receiptHash, evidenceHash, evidenceURI
        );
    }

    function corroborateFastQuarantine(bytes32 challengeId) external onlyValidator {
        Challenge storage c = _challenges[challengeId];
        if (c.state != ChallengeState.Open) revert InvalidChallengeState(c.state);

        bytes32 voteKey = keccak256(abi.encode(VOTE_QUARANTINE, block.chainid, address(this), challengeId));
        uint256 votes = _recordValidatorVote(voteKey);
        emit FastQuarantineVoted(challengeId, msg.sender, votes);

        if (votes >= FAST_QUARANTINE_QUORUM) {
            c.state = ChallengeState.Quarantined;
            registry.setEntityQuarantine(c.entityId, uint64(block.timestamp) + QUARANTINE_DURATION, challengeId);
        }
    }

    function voteChallengeRuling(bytes32 challengeId, bool upholdSlash, uint256 approvedLoss) external onlyValidator {
        Challenge storage c = _challenges[challengeId];
        if (c.state != ChallengeState.Open && c.state != ChallengeState.Quarantined) {
            revert InvalidChallengeState(c.state);
        }
        if (upholdSlash && approvedLoss > c.claimedLoss) revert InvalidParameter();
        if (!upholdSlash && approvedLoss != 0) revert InvalidParameter();

        bytes32 voteKey =
            keccak256(abi.encode(VOTE_RULING, block.chainid, address(this), challengeId, upholdSlash, approvedLoss));
        uint256 votes = _recordValidatorVote(voteKey);
        emit ChallengeRulingVoted(challengeId, msg.sender, upholdSlash, approvedLoss, votes);

        if (votes >= registry.attestationThreshold()) {
            _snapshotActiveVoters(challengeId, voteKey);
            c.approvedLoss = approvedLoss;
            c.appealDeadline = uint64(block.timestamp) + APPEAL_WINDOW;
            c.state = upholdSlash ? ChallengeState.RuledSlash : ChallengeState.RuledReject;
            if (upholdSlash) {
                registry.setEntityQuarantine(c.entityId, c.appealDeadline + 1 days, challengeId);
            }
            emit ChallengeRuled(challengeId, c.state, approvedLoss, c.appealDeadline);
        }
    }

    function appealChallenge(bytes32 challengeId, bytes32 appealEvidenceHash, string calldata appealEvidenceURI)
        external
        nonReentrant
    {
        if (appealEvidenceHash == bytes32(0)) revert InvalidParameter();
        Challenge storage c = _challenges[challengeId];
        if (c.state != ChallengeState.RuledSlash && c.state != ChallengeState.RuledReject) {
            revert InvalidChallengeState(c.state);
        }
        if (block.timestamp >= c.appealDeadline) revert AppealWindowClosed();

        if (c.state == ChallengeState.RuledSlash) {
            EntityVault storage v = _vaults[c.entityId];
            address primaryAdmin = registry.entity(c.entityId).primaryAdmin;
            if (msg.sender != v.depositor && msg.sender != primaryAdmin) revert NotAuthorizedAppellant();
            registry.setEntityQuarantine(c.entityId, uint64(block.timestamp) + QUARANTINE_DURATION, challengeId);
        } else {
            if (msg.sender != c.challenger) revert NotAuthorizedAppellant();
            uint256 extraBond = challengerBondAmount;
            SafeERC20Transfer.safeTransferFromExact(bondToken, msg.sender, address(this), extraBond);
            c.challengerBond += extraBond;
        }

        c.state = ChallengeState.Appealed;
        emit ChallengeAppealed(challengeId, msg.sender, appealEvidenceHash, appealEvidenceURI);
    }

    function voteAppealResolution(bytes32 challengeId, bool upholdSlash, uint256 approvedLoss)
        external
        onlyValidator
        nonReentrant
    {
        Challenge storage c = _challenges[challengeId];
        if (c.state != ChallengeState.Appealed) revert InvalidChallengeState(c.state);
        if (upholdSlash && approvedLoss > c.claimedLoss) revert InvalidParameter();
        if (!upholdSlash && approvedLoss != 0) revert InvalidParameter();

        bytes32 voteKey =
            keccak256(abi.encode(VOTE_APPEAL, block.chainid, address(this), challengeId, upholdSlash, approvedLoss));
        uint256 votes = _recordValidatorVote(voteKey);
        emit ChallengeRulingVoted(challengeId, msg.sender, upholdSlash, approvedLoss, votes);

        if (votes >= registry.attestationThreshold()) {
            _snapshotActiveVoters(challengeId, voteKey);
            c.approvedLoss = approvedLoss;
            if (upholdSlash) {
                _finalizeSlash(challengeId, c);
            } else {
                _finalizeReject(challengeId, c);
            }
        }
    }

    function finalizeChallenge(bytes32 challengeId) external nonReentrant {
        Challenge storage c = _challenges[challengeId];
        if (c.state != ChallengeState.RuledSlash && c.state != ChallengeState.RuledReject) {
            revert InvalidChallengeState(c.state);
        }
        if (block.timestamp < c.appealDeadline) revert AppealWindowOpen(c.appealDeadline);

        if (c.state == ChallengeState.RuledSlash) {
            _finalizeSlash(challengeId, c);
        } else {
            _finalizeReject(challengeId, c);
        }
    }

    function claimPayout(address recipient) external nonReentrant returns (uint256 amount) {
        if (recipient == address(0)) revert ZeroAddress();
        amount = claimablePayouts[msg.sender];
        if (amount == 0) revert NothingToClaim();
        claimablePayouts[msg.sender] = 0;
        SafeERC20Transfer.safeTransfer(bondToken, recipient, amount);
        emit PayoutClaimed(msg.sender, recipient, amount);
    }

    // -------------------------------------------------------------------------
    // Bootstrap & Timelocked Governance
    // -------------------------------------------------------------------------

    function initializeEscrowModule(address module) external onlyOwner {
        if (module == address(0)) revert ZeroAddress();
        if (escrowModule != address(0)) revert EscrowModuleAlreadySet();
        escrowModule = module;
        emit EscrowModuleSet(module);
    }

    function escrowModuleActionHash(address module) public view returns (bytes32) {
        return keccak256(abi.encode(GOV_ESCROW, block.chainid, address(this), module));
    }

    function bondParamsActionHash(uint256 newMinEntityBond, uint256 newChallengerBond) public view returns (bytes32) {
        return keccak256(abi.encode(GOV_PARAMS, block.chainid, address(this), newMinEntityBond, newChallengerBond));
    }

    function treasuryActionHash(address newTreasury) public view returns (bytes32) {
        return keccak256(abi.encode(GOV_TREASURY, block.chainid, address(this), newTreasury));
    }

    function scheduleGovernanceAction(bytes32 actionHash) external onlyOwner returns (uint64 readyAt) {
        if (actionHash == bytes32(0)) revert InvalidParameter();
        if (governanceActionReadyAt[actionHash] != 0) revert GovernanceActionAlreadyScheduled(actionHash);
        readyAt = uint64(block.timestamp) + GOVERNANCE_DELAY;
        governanceActionReadyAt[actionHash] = readyAt;
        emit GovernanceActionScheduled(actionHash, readyAt);
    }

    function cancelGovernanceAction(bytes32 actionHash) external onlyOwner {
        delete governanceActionReadyAt[actionHash];
        emit GovernanceActionCanceled(actionHash);
    }

    function setEscrowModule(address module) external onlyOwner {
        if (module == address(0)) revert ZeroAddress();
        _consumeGovernanceAction(escrowModuleActionHash(module));
        escrowModule = module;
        emit EscrowModuleSet(module);
    }

    function setBondParams(uint256 newMinEntityBond, uint256 newChallengerBond) external onlyOwner {
        if (newMinEntityBond == 0 || newChallengerBond == 0) revert InvalidParameter();
        _consumeGovernanceAction(bondParamsActionHash(newMinEntityBond, newChallengerBond));
        minEntityBond = newMinEntityBond;
        challengerBondAmount = newChallengerBond;
        emit BondParamsSet(newMinEntityBond, newChallengerBond);
    }

    function setInsuranceTreasury(address newTreasury) external onlyOwner {
        if (newTreasury == address(0)) revert ZeroAddress();
        _consumeGovernanceAction(treasuryActionHash(newTreasury));
        insuranceTreasury = newTreasury;
        emit InsuranceTreasurySet(newTreasury);
    }

    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert ZeroAddress();
        pendingOwner = newOwner;
        emit OwnershipTransferStarted(owner, newOwner);
    }

    function acceptOwnership() external {
        if (msg.sender != pendingOwner) revert NotPendingOwner();
        address previous = owner;
        owner = msg.sender;
        pendingOwner = address(0);
        emit OwnershipTransferred(previous, msg.sender);
    }

    // -------------------------------------------------------------------------
    // Internals
    // -------------------------------------------------------------------------

    function _finalizeSlash(bytes32 challengeId, Challenge storage c) private {
        c.state = ChallengeState.FinalizedSlash;
        EntityVault storage v = _vaults[c.entityId];
        if (v.openChallenges > 0) {
            v.openChallenges -= 1;
        }

        uint256 slashed = v.bonded;
        v.bonded = 0;
        v.exitRequestedAt = 0;
        v.exitAvailableAt = 0;

        uint256 victimPayout;
        uint256 bounty;
        uint256 arbiterFee;
        if (slashed > 0) {
            uint256 victimCap = (slashed * VICTIM_CAP_BPS) / 10_000;
            if (c.victim != address(0)) {
                victimPayout = c.approvedLoss < victimCap ? c.approvedLoss : victimCap;
            }
            bounty = (slashed * CHALLENGER_BOUNTY_BPS) / 10_000;
            arbiterFee = (slashed * ARBITER_SLASH_FEE_BPS) / 10_000;
            uint256 treasuryShare = slashed - victimPayout - bounty - arbiterFee;

            if (victimPayout > 0) _credit(c.victim, victimPayout);
            uint256 arbiterDust = _distributeArbiterFee(challengeId, arbiterFee);
            if (treasuryShare + arbiterDust > 0) {
                _credit(insuranceTreasury, treasuryShare + arbiterDust);
            }
        }

        uint256 challengerTotal = c.challengerBond + bounty;
        if (challengerTotal > 0) {
            _credit(c.challenger, challengerTotal);
        }

        registry.banEntity(c.entityId, challengeId);
        emit ChallengeFinalized(challengeId, c.entityId, true, slashed, victimPayout, challengerTotal);
    }

    function _finalizeReject(bytes32 challengeId, Challenge storage c) private {
        c.state = ChallengeState.FinalizedReject;
        EntityVault storage v = _vaults[c.entityId];
        if (v.openChallenges > 0) {
            v.openChallenges -= 1;
        }

        uint256 forfeited = c.challengerBond;
        uint256 merchantComp = (forfeited * REJECT_MERCHANT_BPS) / 10_000;
        uint256 arbiterFee = forfeited - merchantComp;

        address merchantTarget = v.depositor != address(0) ? v.depositor : insuranceTreasury;
        if (merchantComp > 0) {
            _credit(merchantTarget, merchantComp);
        }
        uint256 arbiterDust = _distributeArbiterFee(challengeId, arbiterFee);
        if (arbiterDust > 0) {
            _credit(insuranceTreasury, arbiterDust);
        }

        if (v.openChallenges == 0) {
            registry.clearEntityQuarantine(c.entityId, challengeId);
        }
        emit ChallengeFinalized(challengeId, c.entityId, false, 0, 0, 0);
    }

    function _recordValidatorVote(bytes32 voteKey) private returns (uint256 votes) {
        uint64 epoch = registry.validatorEpoch(msg.sender);
        uint64 existing = _voteEpoch[voteKey][msg.sender];
        if (existing == epoch) revert AlreadyVoted();
        if (existing == 0) {
            _voteVoters[voteKey].push(msg.sender);
        }
        _voteEpoch[voteKey][msg.sender] = epoch;
        votes = _activeVoteCount(voteKey);
    }

    function _activeVoteCount(bytes32 voteKey) private view returns (uint256 count) {
        address[] storage voters = _voteVoters[voteKey];
        uint256 len = voters.length;
        for (uint256 i; i < len; i++) {
            address voter = voters[i];
            if (registry.isActiveValidator(voter)) {
                uint64 votedEpoch = _voteEpoch[voteKey][voter];
                if (votedEpoch != 0 && votedEpoch == registry.validatorEpoch(voter)) {
                    count++;
                }
            }
        }
    }

    function _snapshotActiveVoters(bytes32 challengeId, bytes32 voteKey) private {
        delete _rulingArbiters[challengeId];
        address[] storage voters = _voteVoters[voteKey];
        uint256 len = voters.length;
        for (uint256 i; i < len; i++) {
            address voter = voters[i];
            if (registry.isActiveValidator(voter)) {
                uint64 votedEpoch = _voteEpoch[voteKey][voter];
                if (votedEpoch != 0 && votedEpoch == registry.validatorEpoch(voter)) {
                    _rulingArbiters[challengeId].push(voter);
                }
            }
        }
    }

    function _distributeArbiterFee(bytes32 challengeId, uint256 totalFee) private returns (uint256 dust) {
        if (totalFee == 0) return 0;
        address[] storage arbiters = _rulingArbiters[challengeId];
        uint256 count = arbiters.length;
        if (count == 0) return totalFee;
        uint256 perArbiter = totalFee / count;
        dust = totalFee - (perArbiter * count);
        if (perArbiter > 0) {
            for (uint256 i; i < count; i++) {
                _credit(arbiters[i], perArbiter);
            }
        }
    }

    function _credit(address account, uint256 amount) private {
        claimablePayouts[account] += amount;
        emit PayoutCredited(account, amount);
    }

    function _activeEscrows(bytes32 entityId) private view returns (uint32) {
        if (escrowModule == address(0)) return 0;
        return IOrderEscrowV3(escrowModule).activeEscrowCount(entityId);
    }

    function _consumeGovernanceAction(bytes32 actionHash) private {
        uint64 readyAt = governanceActionReadyAt[actionHash];
        if (readyAt == 0 || block.timestamp < readyAt) revert GovernanceActionNotReady(actionHash, readyAt);
        if (block.timestamp > readyAt + GOVERNANCE_EXPIRY) revert GovernanceActionExpired(actionHash);
        delete governanceActionReadyAt[actionHash];
    }
}

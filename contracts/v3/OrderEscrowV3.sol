// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IMerchantRegistryV3, IMerchantStakingAndDisputesV3, IOrderEscrowV3} from "./interfaces/IV3Types.sol";
import {SafeERC20Transfer} from "./internal/SafeERC20Transfer.sol";

/// @notice Layer 2 per-order delivery-gated escrow for x402 stablecoin checkouts
/// (supports multiple allowlisted tokens such as USDC and EURC on Base).
/// Supports direct ERC-20 transferFrom and cryptographic nonce-bound EIP-3009
/// single-transaction deposits, trust-graduated rolling reserves, permissionless
/// unshipped auto-refunds, and quorum dispute resolution with objective strikes.
contract OrderEscrowV3 is IOrderEscrowV3 {
    error ZeroAddress();
    error NotOwner();
    error NotPendingOwner();
    error NotValidator();
    error NotBuyer();
    error NotRecordController();
    error InvalidParameter();
    error TokenNotAllowed(address token);
    error RecordNotEligible(bytes32 recordId);
    error EscrowAlreadyExists(bytes32 escrowId);
    error InvalidEscrowState(EscrowState current);
    error InvalidShipDeadline();
    error ShipDeadlinePassed(uint64 deadline);
    error ShipDeadlineNotReached(uint64 deadline);
    error ReleaseWindowNotReached(uint64 releaseAt);
    error ReleaseWindowPassed(uint64 releaseAt);
    error AuthorizationNonceMismatch(bytes32 expected, bytes32 actual);
    error InvalidFeeBps(uint16 feeBps);
    error InvalidShareBps(uint16 shareBps);
    error AlreadyVoted();
    error NothingToClaim();
    error Reentrancy();
    error GovernanceActionNotReady(bytes32 actionHash, uint64 readyAt);
    error GovernanceActionExpired(bytes32 actionHash);
    error GovernanceActionAlreadyScheduled(bytes32 actionHash);

    uint16 public constant MAX_PROTOCOL_FEE_BPS = 200; // 2.00% hard cap
    uint64 public constant MAX_SHIP_WINDOW = 30 days;
    uint64 public constant TIER0_HOLD_WINDOW = 10 days;
    uint64 public constant TIER1_HOLD_WINDOW = 7 days;
    uint64 public constant TIER2_HOLD_WINDOW = 5 days;
    uint16 public constant TIER1_UPFRONT_BPS = 5000;   // 50% released on shipment
    uint16 public constant TIER2_UPFRONT_BPS = 8500;   // 85% released on shipment, 15% reserve
    uint32 public constant TIER1_MIN_FULFILLED = 10;
    uint32 public constant TIER2_MIN_FULFILLED = 50;
    uint64 public constant TIER_MIN_AGE = 30 days;
    uint64 public constant GOVERNANCE_DELAY = 48 hours;
    uint64 public constant GOVERNANCE_EXPIRY = 14 days;

    bytes32 private constant ESCROW_ID_DOMAIN = keccak256("AGENTCART_V3_ESCROW_ID");
    bytes32 private constant ESCROW_NONCE_DOMAIN = keccak256("AGENTCART_V3_EIP3009_NONCE");
    bytes32 private constant VOTE_DISPUTE_DOMAIN = keccak256("AGENTCART_V3_ESCROW_DISPUTE");
    bytes32 private constant GOV_TOKEN = keccak256("AGENTCART_V3_ESCROW_GOV_TOKEN");
    bytes32 private constant GOV_FEE = keccak256("AGENTCART_V3_ESCROW_GOV_FEE");
    bytes32 private constant GOV_BONDS = keccak256("AGENTCART_V3_ESCROW_GOV_BONDS");

    IMerchantRegistryV3 public immutable registry;
    IMerchantStakingAndDisputesV3 public immutable stakingModule;

    address public owner;
    address public pendingOwner;
    address public feeRecipient;
    uint16 public protocolFeeBps;
    uint256 public buyerDisputeBondAmount;
    uint256 public tier2MinEntityBond;
    uint256 private _locked = 1;

    mapping(address => bool) public allowedTokens;
    mapping(bytes32 => uint64) public governanceActionReadyAt;
    mapping(bytes32 => EscrowOrder) private _orders;
    mapping(bytes32 => uint32) private _activeEscrowCounts;
    mapping(address => mapping(address => uint256)) public claimablePayouts;

    mapping(bytes32 => address[]) private _voteVoters;
    mapping(bytes32 => mapping(address => uint64)) private _voteEpoch;

    event TokenAllowedSet(address indexed token, bool allowed);
    event ProtocolFeeSet(uint16 feeBps, address indexed feeRecipient);
    event EscrowBondParamsSet(uint256 buyerDisputeBondAmount, uint256 tier2MinEntityBond);
    event GovernanceActionScheduled(bytes32 indexed actionHash, uint64 readyAt);
    event GovernanceActionCanceled(bytes32 indexed actionHash);
    event OwnershipTransferStarted(address indexed previousOwner, address indexed newOwner);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    event EscrowCreated(
        bytes32 indexed escrowId,
        bytes32 indexed entityId,
        bytes32 indexed recordId,
        bytes32 orderHash,
        address token,
        address buyer,
        address merchantPayout,
        uint256 totalAmount,
        uint16 upfrontBps,
        uint64 shipByDeadline
    );
    event EscrowShipped(
        bytes32 indexed escrowId,
        bytes32 trackingCommitment,
        uint256 upfrontReleased,
        uint64 releaseAt
    );
    event EscrowReleased(bytes32 indexed escrowId, uint256 merchantNet, uint256 protocolFee, bool confirmedByBuyer);
    event EscrowRefundedUnshipped(bytes32 indexed escrowId, address indexed buyer, uint256 amount);
    event EscrowDisputeOpened(
        bytes32 indexed escrowId,
        address indexed buyer,
        uint256 buyerDisputeBond,
        bytes32 evidenceHash,
        string evidenceURI
    );
    event EscrowDisputeVoted(bytes32 indexed escrowId, address indexed validator, uint16 buyerShareBps, uint256 votes);
    event EscrowDisputeResolved(
        bytes32 indexed escrowId,
        uint16 buyerShareBps,
        uint256 buyerRefund,
        uint256 merchantNet,
        uint256 protocolFee
    );
    event PayoutCredited(address indexed token, address indexed account, uint256 amount);
    event PayoutClaimed(address indexed token, address indexed account, address indexed recipient, uint256 amount);

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier onlyValidator() {
        if (!registry.isActiveValidator(msg.sender)) revert NotValidator();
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
        address stakingModuleAddress,
        address initialToken,
        address initialFeeRecipient,
        uint16 initialProtocolFeeBps,
        uint256 initialBuyerDisputeBond,
        uint256 initialTier2MinEntityBond
    ) {
        if (
            initialOwner == address(0) || registryAddress == address(0) || stakingModuleAddress == address(0)
                || initialToken == address(0) || initialFeeRecipient == address(0)
        ) revert ZeroAddress();
        if (initialProtocolFeeBps > MAX_PROTOCOL_FEE_BPS) revert InvalidFeeBps(initialProtocolFeeBps);
        if (initialTier2MinEntityBond == 0) revert InvalidParameter();

        owner = initialOwner;
        registry = IMerchantRegistryV3(registryAddress);
        stakingModule = IMerchantStakingAndDisputesV3(stakingModuleAddress);
        allowedTokens[initialToken] = true;
        feeRecipient = initialFeeRecipient;
        protocolFeeBps = initialProtocolFeeBps;
        buyerDisputeBondAmount = initialBuyerDisputeBond;
        tier2MinEntityBond = initialTier2MinEntityBond;

        emit TokenAllowedSet(initialToken, true);
        emit ProtocolFeeSet(initialProtocolFeeBps, initialFeeRecipient);
    }

    // -------------------------------------------------------------------------
    // Views
    // -------------------------------------------------------------------------

    function order(bytes32 escrowId) external view returns (EscrowOrder memory) {
        return _orders[escrowId];
    }

    function activeEscrowCount(bytes32 entityId) external view override returns (uint32) {
        return _activeEscrowCounts[entityId];
    }

    function computeEscrowId(bytes32 recordId, bytes32 orderHash, address buyer) public view returns (bytes32) {
        return keccak256(abi.encode(ESCROW_ID_DOMAIN, block.chainid, address(this), recordId, orderHash, buyer));
    }

    /// @notice Deterministic EIP-3009 nonce committing to all EscrowParams fields so
    /// relayers/facilitators cannot alter payout addresses or deadlines in flight.
    function computeAuthorizationNonce(EscrowParams calldata params) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                ESCROW_NONCE_DOMAIN,
                block.chainid,
                address(this),
                params.recordId,
                params.orderHash,
                params.token,
                params.buyer,
                params.merchantPayout,
                params.amount,
                params.shipByDeadline
            )
        );
    }

    function merchantTier(bytes32 entityId)
        public
        view
        override
        returns (uint8 tier, uint16 upfrontBps, uint64 holdWindow)
    {
        (uint256 bonded, uint32 fulfilledEscrows, uint32 lostEscrows, uint64 firstFulfilledAt) =
            stakingModule.entityTrustStats(entityId);
        bool mature = firstFulfilledAt != 0 && block.timestamp >= firstFulfilledAt + TIER_MIN_AGE;

        if (lostEscrows == 0 && mature && fulfilledEscrows >= TIER2_MIN_FULFILLED && bonded >= tier2MinEntityBond) {
            return (2, TIER2_UPFRONT_BPS, TIER2_HOLD_WINDOW);
        }
        if (lostEscrows == 0 && mature && fulfilledEscrows >= TIER1_MIN_FULFILLED) {
            return (1, TIER1_UPFRONT_BPS, TIER1_HOLD_WINDOW);
        }
        return (0, 0, TIER0_HOLD_WINDOW);
    }

    // -------------------------------------------------------------------------
    // Escrow Creation (Direct ERC-20 & Single-Tx x402 EIP-3009)
    // -------------------------------------------------------------------------

    function createEscrow(EscrowParams calldata params) external nonReentrant returns (bytes32 escrowId) {
        if (msg.sender != params.buyer) revert NotBuyer();
        escrowId = _validateAndStoreEscrow(params);
        SafeERC20Transfer.safeTransferFromExact(params.token, params.buyer, address(this), params.amount);
    }

    function createEscrowWithAuthorization(
        EscrowParams calldata params,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external nonReentrant returns (bytes32 escrowId) {
        bytes32 expectedNonce = computeAuthorizationNonce(params);
        if (nonce != expectedNonce) revert AuthorizationNonceMismatch(expectedNonce, nonce);
        escrowId = _validateAndStoreEscrow(params);
        SafeERC20Transfer.receiveWithAuthorizationExact(
            params.token, params.buyer, address(this), params.amount, validAfter, validBefore, nonce, v, r, s
        );
    }

    // -------------------------------------------------------------------------
    // Fulfillment, Auto-Refund & Disputes
    // -------------------------------------------------------------------------

    function markShipped(bytes32 escrowId, bytes32 trackingCommitment) external nonReentrant {
        if (trackingCommitment == bytes32(0)) revert InvalidParameter();
        EscrowOrder storage o = _orders[escrowId];
        if (o.state != EscrowState.Funded) revert InvalidEscrowState(o.state);
        if (registry.record(o.recordId).controller != msg.sender) revert NotRecordController();
        if (block.timestamp > o.shipByDeadline) revert ShipDeadlinePassed(o.shipByDeadline);

        o.state = EscrowState.Shipped;
        o.trackingCommitment = trackingCommitment;
        o.releaseAt = uint64(block.timestamp) + o.holdWindow;

        uint256 upfrontGross;
        if (o.upfrontBps > 0) {
            upfrontGross = (o.totalAmount * o.upfrontBps) / 10_000;
            if (upfrontGross >= o.remainingAmount) {
                upfrontGross = 0;
            } else if (upfrontGross > 0) {
                o.remainingAmount -= upfrontGross;
                uint256 fee = (upfrontGross * o.protocolFeeBps) / 10_000;
                _payOrCredit(o.token, o.merchantPayout, upfrontGross - fee);
                if (fee > 0) _payOrCredit(o.token, feeRecipient, fee);
            }
        }

        emit EscrowShipped(escrowId, trackingCommitment, upfrontGross, o.releaseAt);
    }

    function refundUnshipped(bytes32 escrowId) external nonReentrant {
        EscrowOrder storage o = _orders[escrowId];
        if (o.state != EscrowState.Funded) revert InvalidEscrowState(o.state);
        if (block.timestamp <= o.shipByDeadline) revert ShipDeadlineNotReached(o.shipByDeadline);

        uint256 refundAmount = o.remainingAmount;
        o.remainingAmount = 0;
        o.state = EscrowState.Refunded;
        _decrementActiveEscrow(o.entityId);

        _payOrCredit(o.token, o.buyer, refundAmount);
        stakingModule.recordEscrowStrike(o.entityId, escrowId);

        emit EscrowRefundedUnshipped(escrowId, o.buyer, refundAmount);
    }

    function confirmDelivery(bytes32 escrowId) external nonReentrant {
        EscrowOrder storage o = _orders[escrowId];
        if (msg.sender != o.buyer) revert NotBuyer();
        if (o.state != EscrowState.Funded && o.state != EscrowState.Shipped) revert InvalidEscrowState(o.state);
        _releaseRemaining(escrowId, o, true);
    }

    function releaseAfterWindow(bytes32 escrowId) external nonReentrant {
        EscrowOrder storage o = _orders[escrowId];
        if (o.state != EscrowState.Shipped) revert InvalidEscrowState(o.state);
        if (block.timestamp < o.releaseAt) revert ReleaseWindowNotReached(o.releaseAt);
        _releaseRemaining(escrowId, o, false);
    }

    function openEscrowDispute(bytes32 escrowId, bytes32 evidenceHash, string calldata evidenceURI)
        external
        nonReentrant
    {
        if (evidenceHash == bytes32(0)) revert InvalidParameter();
        EscrowOrder storage o = _orders[escrowId];
        if (msg.sender != o.buyer) revert NotBuyer();
        if (o.state != EscrowState.Shipped) revert InvalidEscrowState(o.state);
        if (block.timestamp >= o.releaseAt) revert ReleaseWindowPassed(o.releaseAt);

        uint256 bond = buyerDisputeBondAmount;
        if (bond > o.remainingAmount) {
            bond = o.remainingAmount;
        }
        if (bond > 0) {
            SafeERC20Transfer.safeTransferFromExact(o.token, msg.sender, address(this), bond);
        }

        o.buyerDisputeBond = bond;
        o.state = EscrowState.Disputed;
        emit EscrowDisputeOpened(escrowId, msg.sender, bond, evidenceHash, evidenceURI);
    }

    function voteEscrowDispute(bytes32 escrowId, uint16 buyerShareBps) external onlyValidator nonReentrant {
        if (buyerShareBps > 10_000) revert InvalidShareBps(buyerShareBps);
        EscrowOrder storage o = _orders[escrowId];
        if (o.state != EscrowState.Disputed) revert InvalidEscrowState(o.state);

        bytes32 voteKey = keccak256(abi.encode(VOTE_DISPUTE_DOMAIN, block.chainid, address(this), escrowId, buyerShareBps));
        uint64 epoch = registry.validatorEpoch(msg.sender);
        uint64 existing = _voteEpoch[voteKey][msg.sender];
        if (existing == epoch) revert AlreadyVoted();
        if (existing == 0) {
            _voteVoters[voteKey].push(msg.sender);
        }
        _voteEpoch[voteKey][msg.sender] = epoch;

        uint256 votes = _activeVoteCount(voteKey);
        emit EscrowDisputeVoted(escrowId, msg.sender, buyerShareBps, votes);

        if (votes >= registry.attestationThreshold()) {
            _resolveDispute(escrowId, o, buyerShareBps);
        }
    }

    function claimPayout(address token, address recipient) external nonReentrant returns (uint256 amount) {
        if (token == address(0) || recipient == address(0)) revert ZeroAddress();
        amount = claimablePayouts[token][msg.sender];
        if (amount == 0) revert NothingToClaim();
        claimablePayouts[token][msg.sender] = 0;
        SafeERC20Transfer.safeTransfer(token, recipient, amount);
        emit PayoutClaimed(token, msg.sender, recipient, amount);
    }

    // -------------------------------------------------------------------------
    // Timelocked Governance
    // -------------------------------------------------------------------------

    function tokenActionHash(address token, bool allowed) public view returns (bytes32) {
        return keccak256(abi.encode(GOV_TOKEN, block.chainid, address(this), token, allowed));
    }

    function feeActionHash(uint16 newFeeBps, address newFeeRecipient) public view returns (bytes32) {
        return keccak256(abi.encode(GOV_FEE, block.chainid, address(this), newFeeBps, newFeeRecipient));
    }

    function bondParamsActionHash(uint256 newBuyerDisputeBond, uint256 newTier2MinEntityBond)
        public
        view
        returns (bytes32)
    {
        return keccak256(abi.encode(GOV_BONDS, block.chainid, address(this), newBuyerDisputeBond, newTier2MinEntityBond));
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

    function setAllowedToken(address token, bool allowed) external onlyOwner {
        if (token == address(0)) revert ZeroAddress();
        _consumeGovernanceAction(tokenActionHash(token, allowed));
        allowedTokens[token] = allowed;
        emit TokenAllowedSet(token, allowed);
    }

    function setProtocolFee(uint16 newFeeBps, address newFeeRecipient) external onlyOwner {
        if (newFeeRecipient == address(0)) revert ZeroAddress();
        if (newFeeBps > MAX_PROTOCOL_FEE_BPS) revert InvalidFeeBps(newFeeBps);
        _consumeGovernanceAction(feeActionHash(newFeeBps, newFeeRecipient));
        protocolFeeBps = newFeeBps;
        feeRecipient = newFeeRecipient;
        emit ProtocolFeeSet(newFeeBps, newFeeRecipient);
    }

    function setEscrowBondParams(uint256 newBuyerDisputeBond, uint256 newTier2MinEntityBond) external onlyOwner {
        if (newTier2MinEntityBond == 0) revert InvalidParameter();
        _consumeGovernanceAction(bondParamsActionHash(newBuyerDisputeBond, newTier2MinEntityBond));
        buyerDisputeBondAmount = newBuyerDisputeBond;
        tier2MinEntityBond = newTier2MinEntityBond;
        emit EscrowBondParamsSet(newBuyerDisputeBond, newTier2MinEntityBond);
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

    function _validateAndStoreEscrow(EscrowParams calldata params) private returns (bytes32 escrowId) {
        if (!allowedTokens[params.token]) revert TokenNotAllowed(params.token);
        if (
            params.recordId == bytes32(0) || params.orderHash == bytes32(0) || params.buyer == address(0)
                || params.merchantPayout == address(0) || params.amount == 0
        ) revert InvalidParameter();
        if (params.shipByDeadline <= block.timestamp || params.shipByDeadline > block.timestamp + MAX_SHIP_WINDOW) {
            revert InvalidShipDeadline();
        }
        if (!registry.isEligible(params.recordId)) revert RecordNotEligible(params.recordId);

        escrowId = computeEscrowId(params.recordId, params.orderHash, params.buyer);
        if (_orders[escrowId].state != EscrowState.None) revert EscrowAlreadyExists(escrowId);

        IMerchantRegistryV3.MerchantRecord memory rec = registry.record(params.recordId);
        (, uint16 upfrontBps, uint64 holdWindow) = merchantTier(rec.entityId);

        _orders[escrowId] = EscrowOrder({
            entityId: rec.entityId,
            recordId: params.recordId,
            orderHash: params.orderHash,
            token: params.token,
            buyer: params.buyer,
            merchantPayout: params.merchantPayout,
            totalAmount: params.amount,
            remainingAmount: params.amount,
            buyerDisputeBond: 0,
            protocolFeeBps: protocolFeeBps,
            upfrontBps: upfrontBps,
            shipByDeadline: params.shipByDeadline,
            releaseAt: 0,
            holdWindow: holdWindow,
            trackingCommitment: bytes32(0),
            state: EscrowState.Funded
        });
        _activeEscrowCounts[rec.entityId] += 1;

        emit EscrowCreated(
            escrowId,
            rec.entityId,
            params.recordId,
            params.orderHash,
            params.token,
            params.buyer,
            params.merchantPayout,
            params.amount,
            upfrontBps,
            params.shipByDeadline
        );
    }

    function _releaseRemaining(bytes32 escrowId, EscrowOrder storage o, bool confirmedByBuyer) private {
        uint256 rem = o.remainingAmount;
        o.remainingAmount = 0;
        o.state = EscrowState.Released;
        _decrementActiveEscrow(o.entityId);

        uint256 fee = (rem * o.protocolFeeBps) / 10_000;
        uint256 merchantNet = rem - fee;
        _payOrCredit(o.token, o.merchantPayout, merchantNet);
        if (fee > 0) _payOrCredit(o.token, feeRecipient, fee);

        stakingModule.recordFulfilledEscrow(o.entityId);
        emit EscrowReleased(escrowId, merchantNet, fee, confirmedByBuyer);
    }

    function _resolveDispute(bytes32 escrowId, EscrowOrder storage o, uint16 buyerShareBps) private {
        uint256 rem = o.remainingAmount;
        uint256 disputeBond = o.buyerDisputeBond;
        o.remainingAmount = 0;
        o.buyerDisputeBond = 0;
        o.state = buyerShareBps > 0 ? EscrowState.Refunded : EscrowState.Released;
        _decrementActiveEscrow(o.entityId);

        uint256 buyerRefund = (rem * buyerShareBps) / 10_000;
        uint256 merchantGross = rem - buyerRefund;
        uint256 fee = (merchantGross * o.protocolFeeBps) / 10_000;
        uint256 merchantNet = merchantGross - fee;

        if (buyerRefund > 0) _payOrCredit(o.token, o.buyer, buyerRefund);
        if (merchantNet > 0) _payOrCredit(o.token, o.merchantPayout, merchantNet);
        if (fee > 0) _payOrCredit(o.token, feeRecipient, fee);

        if (buyerShareBps >= 5000) {
            if (disputeBond > 0) _payOrCredit(o.token, o.buyer, disputeBond);
            stakingModule.recordEscrowStrike(o.entityId, escrowId);
        } else if (buyerShareBps == 0) {
            if (disputeBond > 0) _payOrCredit(o.token, o.merchantPayout, disputeBond);
            stakingModule.recordFulfilledEscrow(o.entityId);
        } else {
            if (disputeBond > 0) _payOrCredit(o.token, o.buyer, disputeBond);
        }

        emit EscrowDisputeResolved(escrowId, buyerShareBps, buyerRefund, merchantNet, fee);
    }

    function _payOrCredit(address token, address account, uint256 amount) private {
        if (amount == 0) return;
        if (!SafeERC20Transfer.tryTransfer(token, account, amount)) {
            claimablePayouts[token][account] += amount;
            emit PayoutCredited(token, account, amount);
        }
    }

    function _decrementActiveEscrow(bytes32 entityId) private {
        if (_activeEscrowCounts[entityId] > 0) {
            _activeEscrowCounts[entityId] -= 1;
        }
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

    function _consumeGovernanceAction(bytes32 actionHash) private {
        uint64 readyAt = governanceActionReadyAt[actionHash];
        if (readyAt == 0 || block.timestamp < readyAt) revert GovernanceActionNotReady(actionHash, readyAt);
        if (block.timestamp > readyAt + GOVERNANCE_EXPIRY) revert GovernanceActionExpired(actionHash);
        delete governanceActionReadyAt[actionHash];
    }
}

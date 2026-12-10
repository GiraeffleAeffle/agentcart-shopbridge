// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IMerchantRegistryV3, IMerchantStakingAndDisputesV3} from "./interfaces/IV3Types.sol";

/// @notice Canonical single-chain V3 merchant registry: entity-first ownership,
/// rail-agnostic manifests, bounded validator quorum with threshold snapshotting,
/// optional ERC-8004 pointer, 0-delay staking quarantine hook, and O(1) discovery set.
contract MerchantRegistryV3 is IMerchantRegistryV3 {
    error ZeroAddress();
    error NotOwner();
    error NotPendingOwner();
    error NotValidator();
    error NotController();
    error NotEntityAdmin();
    error NotStakingModule();
    error StakingModuleNotSet();
    error StakingModuleAlreadySet();
    error WritesArePaused();
    error InvalidThreshold(uint16 threshold, uint256 activeValidators);
    error TooManyValidators(uint256 count);
    error DuplicateValidator(address validator);
    error InvalidParameter();
    error InvalidURI();
    error InvalidExpiry();
    error DomainAlreadyActive(bytes32 domainHash);
    error EntityBanned(bytes32 entityId);
    error EntityQuarantined(bytes32 entityId);
    error EntityBondInsufficient(bytes32 entityId);
    error AdmissionQuorumNotMet(uint256 votes, uint16 required);
    error AdmissionAlreadyUsed(bytes32 admissionHash);
    error AlreadyVoted();
    error RecordNotActive();
    error RecordNotFound();
    error RecordNotBanned();
    error GovernanceActionNotReady(bytes32 actionHash, uint64 readyAt);
    error GovernanceActionExpired(bytes32 actionHash);
    error GovernanceActionAlreadyScheduled(bytes32 actionHash);

    uint16 public constant MIN_THRESHOLD = 2;
    uint256 public constant MAX_ACTIVE_VALIDATORS = 32;
    uint256 public constant MAX_URI_LENGTH = 512;
    uint64 public constant MAX_ADMISSION_TTL = 365 days;
    uint64 public constant MAX_QUARANTINE_WINDOW = 14 days;
    uint64 public constant GOVERNANCE_DELAY = 48 hours;
    uint64 public constant GOVERNANCE_EXPIRY = 14 days;

    bytes32 private constant ACTION_ADMISSION = keccak256("AGENTCART_V3_ADMISSION");
    bytes32 private constant RECORD_DOMAIN = keccak256("AGENTCART_V3_RECORD");
    bytes32 private constant GOV_VALIDATOR = keccak256("AGENTCART_V3_GOV_VALIDATOR");
    bytes32 private constant GOV_THRESHOLD = keccak256("AGENTCART_V3_GOV_THRESHOLD");
    bytes32 private constant GOV_PAUSE = keccak256("AGENTCART_V3_GOV_PAUSE");
    bytes32 private constant GOV_STAKING = keccak256("AGENTCART_V3_GOV_STAKING");
    bytes32 private constant GOV_SUCCESSOR = keccak256("AGENTCART_V3_GOV_SUCCESSOR");

    address public owner;
    address public pendingOwner;
    address public successorRegistry;
    address private _stakingModule;
    bool private _writesPaused;
    uint16 private _attestationThreshold;
    uint64 private _recordNonce;

    address[] private _activeValidators;
    mapping(address => uint256) private _validatorIndexPlusOne;
    mapping(address => uint64) private _validatorEpochs;

    mapping(bytes32 => uint64) public governanceActionReadyAt;

    mapping(bytes32 => Entity) private _entities;
    mapping(bytes32 => MerchantRecord) private _records;
    mapping(bytes32 => string) private _recordURIs;
    mapping(bytes32 => bytes32) private _activeRecordByDomain;
    mapping(bytes32 => bytes32) private _recordAdmissionHash;

    mapping(bytes32 => address[]) private _admissionVoters;
    mapping(bytes32 => mapping(address => uint64)) private _admissionVoteEpoch;
    mapping(bytes32 => bool) private _usedAdmissions;

    bytes32[] private _indexedRecords;
    mapping(bytes32 => uint256) private _indexedRecordIndexPlusOne;

    event StakingModuleSet(address indexed module);
    event SuccessorRegistrySet(address indexed successor);
    event WritesPausedSet(bool paused);
    event ValidatorSet(address indexed validator, bool enabled, uint64 epoch);
    event AttestationThresholdSet(uint16 threshold);
    event OwnershipTransferStarted(address indexed previousOwner, address indexed newOwner);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event GovernanceActionScheduled(bytes32 indexed actionHash, uint64 readyAt);
    event GovernanceActionCanceled(bytes32 indexed actionHash);

    event AdmissionApproved(
        bytes32 indexed admissionHash,
        bytes32 indexed entityId,
        address indexed validator,
        address controller,
        bytes32 domainHash,
        bytes32 manifestHash,
        uint32 railMask,
        uint64 expiresAt
    );
    event MerchantRegistered(
        bytes32 indexed recordId,
        bytes32 indexed entityId,
        address indexed controller,
        bytes32 domainHash,
        bytes32 manifestHash,
        uint32 railMask,
        uint64 expiresAt,
        string recordURI
    );
    event MerchantUpdated(
        bytes32 indexed recordId,
        bytes32 indexed entityId,
        address indexed controller,
        bytes32 manifestHash,
        uint32 railMask,
        uint64 expiresAt,
        uint64 generation,
        string recordURI
    );
    event MerchantRevoked(bytes32 indexed recordId, bytes32 indexed entityId, bytes32 reasonHash);
    event EntityPrimaryAdminChanged(bytes32 indexed entityId, address indexed newAdmin);
    event EntityERC8004AgentLinked(bytes32 indexed entityId, uint256 indexed agentId);
    event EntityQuarantinedEvent(bytes32 indexed entityId, uint64 untilTimestamp, bytes32 indexed caseId);
    event EntityQuarantineCleared(bytes32 indexed entityId, bytes32 indexed caseId);
    event EntityBannedEvent(bytes32 indexed entityId, bytes32 indexed caseId);
    event IndexedRecordPruned(bytes32 indexed recordId);

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier onlyValidator() {
        if (_validatorIndexPlusOne[msg.sender] == 0) revert NotValidator();
        _;
    }

    modifier onlyStakingModule() {
        if (_stakingModule == address(0) || msg.sender != _stakingModule) revert NotStakingModule();
        _;
    }

    modifier whenNotPaused() {
        if (_writesPaused) revert WritesArePaused();
        _;
    }

    constructor(address initialOwner, address[] memory initialValidators, uint16 initialThreshold) {
        if (initialOwner == address(0)) revert ZeroAddress();
        uint256 count = initialValidators.length;
        if (count > MAX_ACTIVE_VALIDATORS) revert TooManyValidators(count);
        if (initialThreshold < MIN_THRESHOLD || initialThreshold > count) {
            revert InvalidThreshold(initialThreshold, count);
        }
        owner = initialOwner;
        for (uint256 i; i < count; i++) {
            address validator = initialValidators[i];
            if (validator == address(0)) revert ZeroAddress();
            if (_validatorIndexPlusOne[validator] != 0) revert DuplicateValidator(validator);
            _activeValidators.push(validator);
            _validatorIndexPlusOne[validator] = _activeValidators.length;
            _validatorEpochs[validator] = 1;
            emit ValidatorSet(validator, true, 1);
        }
        _attestationThreshold = initialThreshold;
        emit AttestationThresholdSet(initialThreshold);
    }

    // -------------------------------------------------------------------------
    // Views
    // -------------------------------------------------------------------------

    function stakingModule() external view override returns (address) {
        return _stakingModule;
    }

    function writesPaused() external view override returns (bool) {
        return _writesPaused;
    }

    function attestationThreshold() external view override returns (uint16) {
        return _attestationThreshold;
    }

    function activeValidatorCount() external view returns (uint256) {
        return _activeValidators.length;
    }

    function activeValidatorAt(uint256 index) external view returns (address) {
        return _activeValidators[index];
    }

    function isActiveValidator(address account) external view override returns (bool) {
        return _validatorIndexPlusOne[account] != 0;
    }

    function validatorEpoch(address account) external view override returns (uint64) {
        return _validatorEpochs[account];
    }

    function entity(bytes32 entityId) external view override returns (Entity memory) {
        return _entities[entityId];
    }

    function record(bytes32 recordId) external view override returns (MerchantRecord memory) {
        return _records[recordId];
    }

    function recordURI(bytes32 recordId) external view override returns (string memory) {
        return _recordURIs[recordId];
    }

    function activeRecordForDomain(bytes32 domainHash) external view override returns (bytes32) {
        return _activeRecordByDomain[domainHash];
    }

    function indexedRecordCount() external view override returns (uint256) {
        return _indexedRecords.length;
    }

    function indexedRecordIdAt(uint256 index) external view override returns (bytes32) {
        return _indexedRecords[index];
    }

    function admissionActionHash(
        bytes32 entityId,
        address controller,
        bytes32 domainHash,
        bytes32 manifestHash,
        uint32 railMask,
        uint64 expiresAt
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                ACTION_ADMISSION,
                block.chainid,
                address(this),
                entityId,
                controller,
                domainHash,
                manifestHash,
                railMask,
                expiresAt
            )
        );
    }

    function activeAdmissionVoteCount(bytes32 admissionHash) public view returns (uint256 count) {
        address[] storage voters = _admissionVoters[admissionHash];
        uint256 len = voters.length;
        for (uint256 i; i < len; i++) {
            address voter = voters[i];
            if (_validatorIndexPlusOne[voter] != 0) {
                uint64 votedEpoch = _admissionVoteEpoch[admissionHash][voter];
                if (votedEpoch != 0 && votedEpoch == _validatorEpochs[voter]) {
                    count++;
                }
            }
        }
    }

    function hasRecordEligibility(bytes32 recordId) public view override returns (bool) {
        MerchantRecord storage rec = _records[recordId];
        if (rec.status != RecordStatus.Active) return false;
        if (block.timestamp >= rec.admissionExpiresAt) return false;
        Entity storage ent = _entities[rec.entityId];
        if (ent.banned) return false;
        if (block.timestamp <= ent.quarantinedUntil) return false;
        if (_stakingModule == address(0)) return false;
        if (!IMerchantStakingAndDisputesV3(_stakingModule).hasRequiredBond(rec.entityId)) return false;
        bytes32 admissionHash = _recordAdmissionHash[recordId];
        if (admissionHash == bytes32(0)) return false;
        return activeAdmissionVoteCount(admissionHash) >= rec.admittedThreshold;
    }

    function isEligible(bytes32 recordId) external view override returns (bool) {
        if (_writesPaused) return false;
        return hasRecordEligibility(recordId);
    }

    // -------------------------------------------------------------------------
    // Admission & Merchant Lifecycle
    // -------------------------------------------------------------------------

    function approveAdmission(
        bytes32 entityId,
        address controller,
        bytes32 domainHash,
        bytes32 manifestHash,
        uint32 railMask,
        uint64 expiresAt
    ) external onlyValidator whenNotPaused returns (bytes32 admissionHash, uint256 votes) {
        if (entityId == bytes32(0) || controller == address(0) || domainHash == bytes32(0) || manifestHash == bytes32(0) || railMask == 0) {
            revert InvalidParameter();
        }
        if (expiresAt <= block.timestamp || expiresAt > block.timestamp + MAX_ADMISSION_TTL) {
            revert InvalidExpiry();
        }
        if (_entities[entityId].banned) revert EntityBanned(entityId);

        admissionHash = admissionActionHash(entityId, controller, domainHash, manifestHash, railMask, expiresAt);
        if (_usedAdmissions[admissionHash]) revert AdmissionAlreadyUsed(admissionHash);

        uint64 epoch = _validatorEpochs[msg.sender];
        uint64 existingEpoch = _admissionVoteEpoch[admissionHash][msg.sender];
        if (existingEpoch == epoch) revert AlreadyVoted();
        if (existingEpoch == 0) {
            _admissionVoters[admissionHash].push(msg.sender);
        }
        _admissionVoteEpoch[admissionHash][msg.sender] = epoch;
        votes = activeAdmissionVoteCount(admissionHash);

        emit AdmissionApproved(admissionHash, entityId, msg.sender, controller, domainHash, manifestHash, railMask, expiresAt);
    }

    function register(
        bytes32 entityId,
        bytes32 domainHash,
        bytes32 manifestHash,
        uint32 railMask,
        uint64 expiresAt,
        string calldata uri,
        uint256 erc8004AgentId
    ) external whenNotPaused returns (bytes32 recordId) {
        _requireValidURI(uri);
        _requireEntityActiveAndBonded(entityId);
        if (_activeRecordByDomain[domainHash] != bytes32(0)) revert DomainAlreadyActive(domainHash);

        Entity storage ent = _entities[entityId];
        if (ent.primaryAdmin == address(0)) {
            ent.primaryAdmin = msg.sender;
            ent.createdAt = uint64(block.timestamp);
            if (erc8004AgentId != 0) {
                ent.erc8004AgentId = erc8004AgentId;
                emit EntityERC8004AgentLinked(entityId, erc8004AgentId);
            }
        } else if (ent.primaryAdmin != msg.sender) {
            revert NotEntityAdmin();
        }

        bytes32 admissionHash = _consumeAdmission(entityId, msg.sender, domainHash, manifestHash, railMask, expiresAt);

        recordId = keccak256(abi.encode(RECORD_DOMAIN, block.chainid, address(this), entityId, domainHash, ++_recordNonce));
        _records[recordId] = MerchantRecord({
            entityId: entityId,
            controller: msg.sender,
            domainHash: domainHash,
            manifestHash: manifestHash,
            railMask: railMask,
            updatedAt: uint64(block.timestamp),
            admissionExpiresAt: expiresAt,
            generation: 1,
            admittedThreshold: _attestationThreshold,
            status: RecordStatus.Active
        });
        _recordURIs[recordId] = uri;
        _recordAdmissionHash[recordId] = admissionHash;
        _activeRecordByDomain[domainHash] = recordId;
        ent.activeRecordCount += 1;
        _addIndexedRecord(recordId);

        emit MerchantRegistered(recordId, entityId, msg.sender, domainHash, manifestHash, railMask, expiresAt, uri);
    }

    function updateOrRenew(
        bytes32 recordId,
        bytes32 manifestHash,
        uint32 railMask,
        uint64 expiresAt,
        string calldata uri
    ) external whenNotPaused {
        _requireValidURI(uri);
        MerchantRecord storage rec = _records[recordId];
        if (rec.status != RecordStatus.Active) revert RecordNotActive();
        if (rec.controller != msg.sender) revert NotController();
        _requireEntityActiveAndBonded(rec.entityId);

        bytes32 admissionHash = _consumeAdmission(rec.entityId, msg.sender, rec.domainHash, manifestHash, railMask, expiresAt);

        rec.manifestHash = manifestHash;
        rec.railMask = railMask;
        rec.updatedAt = uint64(block.timestamp);
        rec.admissionExpiresAt = expiresAt;
        rec.generation += 1;
        rec.admittedThreshold = _attestationThreshold;
        _recordURIs[recordId] = uri;
        _recordAdmissionHash[recordId] = admissionHash;
        _addIndexedRecord(recordId);

        emit MerchantUpdated(recordId, rec.entityId, msg.sender, manifestHash, railMask, expiresAt, rec.generation, uri);
    }

    function setController(
        bytes32 recordId,
        address newController,
        bytes32 manifestHash,
        uint32 railMask,
        uint64 expiresAt,
        string calldata uri
    ) external whenNotPaused {
        if (newController == address(0)) revert ZeroAddress();
        _requireValidURI(uri);
        MerchantRecord storage rec = _records[recordId];
        if (rec.status != RecordStatus.Active) revert RecordNotActive();
        Entity storage ent = _entities[rec.entityId];
        if (msg.sender != rec.controller && msg.sender != ent.primaryAdmin) revert NotController();
        _requireEntityActiveAndBonded(rec.entityId);

        bytes32 admissionHash = _consumeAdmission(rec.entityId, newController, rec.domainHash, manifestHash, railMask, expiresAt);

        rec.controller = newController;
        rec.manifestHash = manifestHash;
        rec.railMask = railMask;
        rec.updatedAt = uint64(block.timestamp);
        rec.admissionExpiresAt = expiresAt;
        rec.generation += 1;
        rec.admittedThreshold = _attestationThreshold;
        _recordURIs[recordId] = uri;
        _recordAdmissionHash[recordId] = admissionHash;
        _addIndexedRecord(recordId);

        emit MerchantUpdated(recordId, rec.entityId, newController, manifestHash, railMask, expiresAt, rec.generation, uri);
    }

    function setEntityPrimaryAdmin(bytes32 entityId, address newAdmin) external whenNotPaused {
        if (newAdmin == address(0)) revert ZeroAddress();
        Entity storage ent = _entities[entityId];
        if (ent.primaryAdmin == address(0) || msg.sender != ent.primaryAdmin) revert NotEntityAdmin();
        if (ent.banned) revert EntityBanned(entityId);
        ent.primaryAdmin = newAdmin;
        emit EntityPrimaryAdminChanged(entityId, newAdmin);
    }

    function setERC8004AgentId(bytes32 entityId, uint256 agentId) external whenNotPaused {
        Entity storage ent = _entities[entityId];
        if (ent.primaryAdmin == address(0) || msg.sender != ent.primaryAdmin) revert NotEntityAdmin();
        if (ent.banned) revert EntityBanned(entityId);
        ent.erc8004AgentId = agentId;
        emit EntityERC8004AgentLinked(entityId, agentId);
    }

    function revoke(bytes32 recordId, bytes32 reasonHash) external whenNotPaused {
        MerchantRecord storage rec = _records[recordId];
        if (rec.status == RecordStatus.None || rec.status == RecordStatus.Revoked) revert RecordNotActive();
        Entity storage ent = _entities[rec.entityId];
        if (msg.sender != rec.controller && msg.sender != ent.primaryAdmin) revert NotController();
        _revokeRecord(recordId, rec, ent, reasonHash);
    }

    function pruneBannedRecord(bytes32 recordId) external {
        MerchantRecord storage rec = _records[recordId];
        if (rec.status == RecordStatus.None || rec.status == RecordStatus.Revoked) revert RecordNotFound();
        Entity storage ent = _entities[rec.entityId];
        if (!ent.banned) revert RecordNotBanned();
        _revokeRecord(recordId, rec, ent, keccak256("ENTITY_BANNED"));
    }

    function pruneIneligible(bytes32 recordId) external override {
        if (_indexedRecordIndexPlusOne[recordId] == 0) return;
        if (hasRecordEligibility(recordId)) return;
        _removeIndexedRecord(recordId);
        emit IndexedRecordPruned(recordId);
    }

    function refreshIndexedRecord(bytes32 recordId) external override {
        if (!hasRecordEligibility(recordId)) return;
        _addIndexedRecord(recordId);
    }

    // -------------------------------------------------------------------------
    // Staking & Disputes Hooks (0-delay quarantine & O(1) ban)
    // -------------------------------------------------------------------------

    function setEntityQuarantine(bytes32 entityId, uint64 untilTimestamp, bytes32 caseId) external override onlyStakingModule {
        uint64 maxUntil = uint64(block.timestamp) + MAX_QUARANTINE_WINDOW;
        if (untilTimestamp > maxUntil) {
            untilTimestamp = maxUntil;
        }
        Entity storage ent = _entities[entityId];
        if (untilTimestamp > ent.quarantinedUntil) {
            ent.quarantinedUntil = untilTimestamp;
        }
        emit EntityQuarantinedEvent(entityId, ent.quarantinedUntil, caseId);
    }

    function clearEntityQuarantine(bytes32 entityId, bytes32 caseId) external override onlyStakingModule {
        _entities[entityId].quarantinedUntil = 0;
        emit EntityQuarantineCleared(entityId, caseId);
    }

    function banEntity(bytes32 entityId, bytes32 caseId) external override onlyStakingModule {
        _entities[entityId].banned = true;
        emit EntityBannedEvent(entityId, caseId);
    }

    // -------------------------------------------------------------------------
    // Bootstrap & Timelocked Governance
    // -------------------------------------------------------------------------

    function initializeStakingModule(address module) external onlyOwner {
        if (module == address(0)) revert ZeroAddress();
        if (_stakingModule != address(0)) revert StakingModuleAlreadySet();
        _stakingModule = module;
        emit StakingModuleSet(module);
    }

    function validatorActionHash(address validator, bool enabled) public view returns (bytes32) {
        return keccak256(abi.encode(GOV_VALIDATOR, block.chainid, address(this), validator, enabled));
    }

    function thresholdActionHash(uint16 threshold) public view returns (bytes32) {
        return keccak256(abi.encode(GOV_THRESHOLD, block.chainid, address(this), threshold));
    }

    function pauseActionHash(bool paused) public view returns (bytes32) {
        return keccak256(abi.encode(GOV_PAUSE, block.chainid, address(this), paused));
    }

    function stakingModuleActionHash(address module) public view returns (bytes32) {
        return keccak256(abi.encode(GOV_STAKING, block.chainid, address(this), module));
    }

    function successorActionHash(address successor) public view returns (bytes32) {
        return keccak256(abi.encode(GOV_SUCCESSOR, block.chainid, address(this), successor));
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

    function setValidator(address validator, bool enabled) external onlyOwner {
        if (validator == address(0)) revert ZeroAddress();
        _consumeGovernanceAction(validatorActionHash(validator, enabled));
        uint256 idxPlusOne = _validatorIndexPlusOne[validator];
        if (enabled) {
            if (idxPlusOne != 0) return;
            if (_activeValidators.length >= MAX_ACTIVE_VALIDATORS) {
                revert TooManyValidators(_activeValidators.length + 1);
            }
            _activeValidators.push(validator);
            _validatorIndexPlusOne[validator] = _activeValidators.length;
            _validatorEpochs[validator] += 1;
            emit ValidatorSet(validator, true, _validatorEpochs[validator]);
        } else {
            if (idxPlusOne == 0) return;
            uint256 newCount = _activeValidators.length - 1;
            if (newCount < _attestationThreshold) revert InvalidThreshold(_attestationThreshold, newCount);
            uint256 idx = idxPlusOne - 1;
            uint256 lastIdx = _activeValidators.length - 1;
            if (idx != lastIdx) {
                address moved = _activeValidators[lastIdx];
                _activeValidators[idx] = moved;
                _validatorIndexPlusOne[moved] = idxPlusOne;
            }
            _activeValidators.pop();
            delete _validatorIndexPlusOne[validator];
            _validatorEpochs[validator] += 1;
            emit ValidatorSet(validator, false, _validatorEpochs[validator]);
        }
    }

    function setAttestationThreshold(uint16 threshold) external onlyOwner {
        _consumeGovernanceAction(thresholdActionHash(threshold));
        if (threshold < MIN_THRESHOLD || threshold > _activeValidators.length) {
            revert InvalidThreshold(threshold, _activeValidators.length);
        }
        _attestationThreshold = threshold;
        emit AttestationThresholdSet(threshold);
    }

    function setWritesPaused(bool paused) external onlyOwner {
        _consumeGovernanceAction(pauseActionHash(paused));
        _writesPaused = paused;
        emit WritesPausedSet(paused);
    }

    function setStakingModule(address module) external onlyOwner {
        if (module == address(0)) revert ZeroAddress();
        _consumeGovernanceAction(stakingModuleActionHash(module));
        _stakingModule = module;
        emit StakingModuleSet(module);
    }

    function setSuccessorRegistry(address successor) external onlyOwner {
        if (successor == address(0)) revert ZeroAddress();
        _consumeGovernanceAction(successorActionHash(successor));
        successorRegistry = successor;
        emit SuccessorRegistrySet(successor);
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

    function _requireValidURI(string calldata uri) private pure {
        uint256 len = bytes(uri).length;
        if (len == 0 || len > MAX_URI_LENGTH) revert InvalidURI();
    }

    function _requireEntityActiveAndBonded(bytes32 entityId) private view {
        if (_stakingModule == address(0)) revert StakingModuleNotSet();
        Entity storage ent = _entities[entityId];
        if (ent.banned) revert EntityBanned(entityId);
        if (block.timestamp <= ent.quarantinedUntil) revert EntityQuarantined(entityId);
        if (!IMerchantStakingAndDisputesV3(_stakingModule).hasRequiredBond(entityId)) {
            revert EntityBondInsufficient(entityId);
        }
    }

    function _consumeAdmission(
        bytes32 entityId,
        address controller,
        bytes32 domainHash,
        bytes32 manifestHash,
        uint32 railMask,
        uint64 expiresAt
    ) private returns (bytes32 admissionHash) {
        if (expiresAt <= block.timestamp || expiresAt > block.timestamp + MAX_ADMISSION_TTL) {
            revert InvalidExpiry();
        }
        admissionHash = admissionActionHash(entityId, controller, domainHash, manifestHash, railMask, expiresAt);
        if (_usedAdmissions[admissionHash]) revert AdmissionAlreadyUsed(admissionHash);
        uint256 votes = activeAdmissionVoteCount(admissionHash);
        if (votes < _attestationThreshold) revert AdmissionQuorumNotMet(votes, _attestationThreshold);
        _usedAdmissions[admissionHash] = true;
    }

    function _revokeRecord(
        bytes32 recordId,
        MerchantRecord storage rec,
        Entity storage ent,
        bytes32 reasonHash
    ) private {
        rec.status = RecordStatus.Revoked;
        rec.updatedAt = uint64(block.timestamp);
        if (_activeRecordByDomain[rec.domainHash] == recordId) {
            delete _activeRecordByDomain[rec.domainHash];
        }
        if (ent.activeRecordCount > 0) {
            ent.activeRecordCount -= 1;
        }
        _removeIndexedRecord(recordId);
        emit MerchantRevoked(recordId, rec.entityId, reasonHash);
    }

    function _addIndexedRecord(bytes32 recordId) private {
        if (_indexedRecordIndexPlusOne[recordId] != 0) return;
        _indexedRecords.push(recordId);
        _indexedRecordIndexPlusOne[recordId] = _indexedRecords.length;
    }

    function _removeIndexedRecord(bytes32 recordId) private {
        uint256 idxPlusOne = _indexedRecordIndexPlusOne[recordId];
        if (idxPlusOne == 0) return;
        uint256 idx = idxPlusOne - 1;
        uint256 lastIdx = _indexedRecords.length - 1;
        if (idx != lastIdx) {
            bytes32 moved = _indexedRecords[lastIdx];
            _indexedRecords[idx] = moved;
            _indexedRecordIndexPlusOne[moved] = idxPlusOne;
        }
        _indexedRecords.pop();
        delete _indexedRecordIndexPlusOne[recordId];
    }

    function _consumeGovernanceAction(bytes32 actionHash) private {
        uint64 readyAt = governanceActionReadyAt[actionHash];
        if (readyAt == 0 || block.timestamp < readyAt) revert GovernanceActionNotReady(actionHash, readyAt);
        if (block.timestamp > readyAt + GOVERNANCE_EXPIRY) revert GovernanceActionExpired(actionHash);
        delete governanceActionReadyAt[actionHash];
    }
}

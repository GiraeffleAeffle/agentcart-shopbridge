// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IDiscoveryIndexV3, IMerchantRegistryV3} from "./interfaces/IV3Types.sol";

/// @notice Unranked O(1) swap-removal discovery index for V3 merchants.
/// Merchants declare bounded sorted composite bucket hashes (for example
/// keccak256(categoryHash, regionCode)) alongside cached railMask bitfields
/// so buyer agents sample uniformly at one finalized block without trusting any indexer.
contract DiscoveryIndexV3 is IDiscoveryIndexV3 {
    error ZeroAddress();
    error NotController();
    error RecordNotActive();
    error ManifestHashMismatch(bytes32 expected, bytes32 actual);
    error BucketCountInvalid(uint256 count);
    error BucketHashZero(uint256 index);
    error BucketHashesNotStrictlySorted(uint256 index);

    uint256 public constant MAX_BUCKETS_PER_RECORD = 16;

    struct BucketEntry {
        bytes32 recordId;
        uint64 generation;
        uint32 railMask;
    }

    IMerchantRegistryV3 private immutable _registry;

    mapping(bytes32 => BucketState) private _bucketStates;
    mapping(bytes32 => bytes32[]) private _recordBuckets;
    mapping(bytes32 => BucketEntry[]) private _bucketEntries;
    mapping(bytes32 => mapping(bytes32 => uint256)) private _bucketIndexPlusOne;

    event BucketSetPublished(
        bytes32 indexed recordId,
        bytes32 indexed manifestHash,
        bytes32 indexed bucketSetHash,
        uint64 generation,
        uint32 railMask,
        uint8 bucketCount
    );
    event BucketDeclared(bytes32 indexed bucketHash, bytes32 indexed recordId, uint64 indexed generation, uint32 railMask);

    constructor(address registryAddress) {
        if (registryAddress == address(0)) revert ZeroAddress();
        _registry = IMerchantRegistryV3(registryAddress);
        // Sanity check that the target implements the V3 storage-discovery ABI.
        _registry.indexedRecordCount();
    }

    function registry() external view override returns (address) {
        return address(_registry);
    }

    function bucketState(bytes32 recordId) external view returns (BucketState memory) {
        return _bucketStates[recordId];
    }

    function bucketCount(bytes32 bucketHash) external view override returns (uint256) {
        return _bucketEntries[bucketHash].length;
    }

    function bucketEntryAt(bytes32 bucketHash, uint256 index)
        external
        view
        override
        returns (bytes32 recordId, uint64 generation, uint32 railMask)
    {
        BucketEntry storage entry = _bucketEntries[bucketHash][index];
        return (entry.recordId, entry.generation, entry.railMask);
    }

    function publish(bytes32 recordId, bytes32 expectedManifestHash, bytes32[] calldata bucketHashes)
        external
        returns (bytes32 bucketSetHash, uint64 generation)
    {
        IMerchantRegistryV3.MerchantRecord memory current = _requireCurrentController(recordId, expectedManifestHash);
        uint256 count = bucketHashes.length;
        if (count == 0 || count > MAX_BUCKETS_PER_RECORD) revert BucketCountInvalid(count);

        bytes32 previous;
        for (uint256 i; i < count; i++) {
            bytes32 bucketHash = bucketHashes[i];
            if (bucketHash == bytes32(0)) revert BucketHashZero(i);
            if (i != 0 && bucketHash <= previous) revert BucketHashesNotStrictlySorted(i);
            previous = bucketHash;
        }

        _removeBuckets(recordId);
        bucketSetHash = keccak256(abi.encodePacked(bucketHashes));
        generation = current.generation;
        _bucketStates[recordId] = BucketState({
            manifestHash: current.manifestHash,
            bucketSetHash: bucketSetHash,
            generation: generation,
            railMask: current.railMask,
            bucketCount: uint8(count)
        });

        emit BucketSetPublished(recordId, current.manifestHash, bucketSetHash, generation, current.railMask, uint8(count));
        for (uint256 i; i < count; i++) {
            bytes32 bucketHash = bucketHashes[i];
            _recordBuckets[recordId].push(bucketHash);
            _bucketEntries[bucketHash].push(BucketEntry(recordId, generation, current.railMask));
            _bucketIndexPlusOne[bucketHash][recordId] = _bucketEntries[bucketHash].length;
            emit BucketDeclared(bucketHash, recordId, generation, current.railMask);
        }
    }

    function clear(bytes32 recordId, bytes32 expectedManifestHash) external returns (uint64 generation) {
        IMerchantRegistryV3.MerchantRecord memory current = _requireCurrentController(recordId, expectedManifestHash);
        _removeBuckets(recordId);
        generation = current.generation;
        _bucketStates[recordId] = BucketState({
            manifestHash: current.manifestHash,
            bucketSetHash: bytes32(0),
            generation: generation,
            railMask: current.railMask,
            bucketCount: 0
        });
        emit BucketSetPublished(recordId, current.manifestHash, bytes32(0), generation, current.railMask, 0);
    }

    function isCurrent(bytes32 recordId) public view override returns (bool) {
        IMerchantRegistryV3.MerchantRecord memory current = _registry.record(recordId);
        BucketState storage state = _bucketStates[recordId];
        return current.status == IMerchantRegistryV3.RecordStatus.Active
            && state.generation != 0
            && state.generation == current.generation
            && state.manifestHash == current.manifestHash
            && state.railMask == current.railMask;
    }

    function prune(bytes32 recordId) external override {
        if (_recordBuckets[recordId].length == 0) return;
        if (isCurrent(recordId) && _registry.hasRecordEligibility(recordId)) return;
        _removeBuckets(recordId);
        _bucketStates[recordId] = BucketState({
            manifestHash: bytes32(0),
            bucketSetHash: bytes32(0),
            generation: 0,
            railMask: 0,
            bucketCount: 0
        });
        emit BucketSetPublished(recordId, bytes32(0), bytes32(0), 0, 0, 0);
    }

    function _removeBuckets(bytes32 recordId) private {
        bytes32[] storage buckets = _recordBuckets[recordId];
        uint256 len = buckets.length;
        for (uint256 i; i < len; i++) {
            bytes32 bucketHash = buckets[i];
            BucketEntry[] storage entries = _bucketEntries[bucketHash];
            uint256 idxPlusOne = _bucketIndexPlusOne[bucketHash][recordId];
            uint256 idx = idxPlusOne - 1;
            uint256 lastIdx = entries.length - 1;
            if (idx != lastIdx) {
                BucketEntry memory moved = entries[lastIdx];
                entries[idx] = moved;
                _bucketIndexPlusOne[bucketHash][moved.recordId] = idxPlusOne;
            }
            entries.pop();
            delete _bucketIndexPlusOne[bucketHash][recordId];
        }
        delete _recordBuckets[recordId];
    }

    function _requireCurrentController(bytes32 recordId, bytes32 expectedManifestHash)
        private
        view
        returns (IMerchantRegistryV3.MerchantRecord memory current)
    {
        current = _registry.record(recordId);
        if (current.status != IMerchantRegistryV3.RecordStatus.Active) revert RecordNotActive();
        if (current.controller != msg.sender) revert NotController();
        if (current.manifestHash != expectedManifestHash) {
            revert ManifestHashMismatch(expectedManifestHash, current.manifestHash);
        }
    }
}

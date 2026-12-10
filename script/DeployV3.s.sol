// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {MerchantRegistryV3} from "../contracts/v3/MerchantRegistryV3.sol";
import {MerchantStakingAndDisputesV3} from "../contracts/v3/MerchantStakingAndDisputesV3.sol";
import {OrderEscrowV3} from "../contracts/v3/OrderEscrowV3.sol";
import {DiscoveryIndexV3} from "../contracts/v3/DiscoveryIndexV3.sol";

interface VmDeploy {
    function envAddress(string calldata name) external returns (address);
    function envOr(string calldata name, address defaultValue) external returns (address);
    function envOr(string calldata name, uint256 defaultValue) external returns (uint256);
    function startBroadcast() external;
    function stopBroadcast() external;
}

/// @notice Turnkey Base Sepolia / Base Mainnet deployment script for the modular V3 suite.
///
/// Required environment variables:
///   V3_DEPLOYER           - Broadcast signer that initializes module links and starts ownership transfer
///   V3_GOVERNANCE_SAFE    - 2-of-3 Safe receiving pending ownership of Registry, Staking, and Escrow
///   V3_VALIDATOR_1        - Independent active validator 1
///   V3_VALIDATOR_2        - Independent active validator 2
///   V3_VALIDATOR_3        - Independent active validator 3
///   V3_BOND_TOKEN         - USDC (Base Mainnet: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913,
///                                 Base Sepolia: 0x036CbD53842c5426634e7929541eC2318f3dCF7e)
///   V3_INSURANCE_TREASURY - Recipient of residual slashed bonds (never arbiters)
///   V3_FEE_RECIPIENT      - Recipient of capped escrow protocol fee
///
/// Optional environment variables:
///   V3_THRESHOLD          - Initial validator threshold (default: 2)
///   V3_MIN_ENTITY_BOND    - Minimum entity bond in token base units (default: 500_000_000 = 500 USDC)
///   V3_CHALLENGER_BOND    - Anti-spam challenger bond (default: 25_000_000 = 25 USDC)
///   V3_ESCROW_FEE_BPS     - Escrow protocol fee bps <= 200 (default: 50 = 0.50%)
///   V3_BUYER_DISPUTE_BOND - Buyer anti-griefing dispute bond (default: 10_000_000 = 10 USDC)
///   V3_TIER2_MIN_BOND     - Minimum entity bond for Tier 2 rolling reserve (default: 1_000_000_000 = 1000 USDC)
///   V3_EXTRA_TOKEN        - Optional second escrow token to schedule (e.g. Base EURC)
contract DeployV3 {
    VmDeploy private constant vm = VmDeploy(address(uint160(uint256(keccak256("hevm cheat code")))));

    struct DeployConfig {
        address deployer;
        address governanceSafe;
        address bondToken;
        address treasury;
        address feeRecipient;
        address extraToken;
        uint16 threshold;
        uint16 feeBps;
        uint256 minEntityBond;
        uint256 challengerBond;
        uint256 buyerDisputeBond;
        uint256 tier2MinBond;
    }

    struct Deployment {
        address registry;
        address staking;
        address escrow;
        address discoveryIndex;
    }

    function _loadConfig() private returns (DeployConfig memory cfg, address[] memory validators) {
        cfg = DeployConfig({
            deployer: vm.envAddress("V3_DEPLOYER"),
            governanceSafe: vm.envAddress("V3_GOVERNANCE_SAFE"),
            bondToken: vm.envAddress("V3_BOND_TOKEN"),
            treasury: vm.envAddress("V3_INSURANCE_TREASURY"),
            feeRecipient: vm.envAddress("V3_FEE_RECIPIENT"),
            extraToken: vm.envOr("V3_EXTRA_TOKEN", address(0)),
            threshold: uint16(vm.envOr("V3_THRESHOLD", uint256(2))),
            feeBps: uint16(vm.envOr("V3_ESCROW_FEE_BPS", uint256(50))),
            minEntityBond: vm.envOr("V3_MIN_ENTITY_BOND", uint256(500e6)),
            challengerBond: vm.envOr("V3_CHALLENGER_BOND", uint256(25e6)),
            buyerDisputeBond: vm.envOr("V3_BUYER_DISPUTE_BOND", uint256(10e6)),
            tier2MinBond: vm.envOr("V3_TIER2_MIN_BOND", uint256(1000e6))
        });
        validators = new address[](3);
        validators[0] = vm.envAddress("V3_VALIDATOR_1");
        validators[1] = vm.envAddress("V3_VALIDATOR_2");
        validators[2] = vm.envAddress("V3_VALIDATOR_3");
    }

    function run() external returns (Deployment memory deployed) {
        (DeployConfig memory cfg, address[] memory validators) = _loadConfig();

        vm.startBroadcast();

        MerchantRegistryV3 registry = new MerchantRegistryV3(cfg.deployer, validators, cfg.threshold);
        MerchantStakingAndDisputesV3 staking = new MerchantStakingAndDisputesV3(
            cfg.deployer, address(registry), cfg.bondToken, cfg.treasury, cfg.minEntityBond, cfg.challengerBond
        );
        OrderEscrowV3 escrow = new OrderEscrowV3(
            cfg.deployer,
            address(registry),
            address(staking),
            cfg.bondToken,
            cfg.feeRecipient,
            cfg.feeBps,
            cfg.buyerDisputeBond,
            cfg.tier2MinBond
        );
        DiscoveryIndexV3 discoveryIndex = new DiscoveryIndexV3(address(registry));

        registry.initializeStakingModule(address(staking));
        staking.initializeEscrowModule(address(escrow));

        if (cfg.extraToken != address(0)) {
            escrow.scheduleGovernanceAction(escrow.tokenActionHash(cfg.extraToken, true));
        }

        if (cfg.governanceSafe != cfg.deployer) {
            registry.transferOwnership(cfg.governanceSafe);
            staking.transferOwnership(cfg.governanceSafe);
            escrow.transferOwnership(cfg.governanceSafe);
        }

        vm.stopBroadcast();

        deployed = Deployment({
            registry: address(registry),
            staking: address(staking),
            escrow: address(escrow),
            discoveryIndex: address(discoveryIndex)
        });
    }
}

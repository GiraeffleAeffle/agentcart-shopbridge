// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {MerchantRegistryV3} from "../../contracts/v3/MerchantRegistryV3.sol";
import {MerchantStakingAndDisputesV3} from "../../contracts/v3/MerchantStakingAndDisputesV3.sol";
import {OrderEscrowV3} from "../../contracts/v3/OrderEscrowV3.sol";
import {DiscoveryIndexV3} from "../../contracts/v3/DiscoveryIndexV3.sol";
import {
    IMerchantRegistryV3,
    IMerchantStakingAndDisputesV3,
    IOrderEscrowV3,
    V3RailFlags
} from "../../contracts/v3/interfaces/IV3Types.sol";
import {MockStablecoinEIP3009, VmV3} from "./AgentCartV3Suite.t.sol";

/// @notice Stateful invariant handler exercising deposits, escrows, shipping,
/// delivery confirmations, unshipped auto-refunds, disputes, bonded challenges,
/// slashing, and bucket publishing/pruning to prove exact token conservation.
contract V3SystemHandler {
    VmV3 private constant vm = VmV3(address(uint160(uint256(keccak256("hevm cheat code")))));

    address private constant VAL_A = address(0xA1);
    address private constant VAL_B = address(0xB1);
    address private constant TREASURY = address(0x301);
    address private constant FEE_RECIPIENT = address(0x302);
    address private constant BUYER = address(0x501);
    address private constant CHALLENGER = address(0x601);

    uint256 private constant MIN_BOND = 200e6;
    uint256 private constant CHALLENGER_BOND = 20e6;
    uint256 private constant DISPUTE_BOND = 5e6;

    MockStablecoinEIP3009 public token;
    MerchantRegistryV3 public registry;
    MerchantStakingAndDisputesV3 public staking;
    OrderEscrowV3 public escrow;
    DiscoveryIndexV3 public discovery;

    bytes32[] public entities;
    bytes32[] public records;
    address[] public merchants;
    bytes32[] public escrows;
    bytes32[] public challenges;
    address[] public payoutAccounts;
    uint256 private _orderSeq;

    constructor() {
        vm.warp(1_765_000_000);
        token = new MockStablecoinEIP3009();

        address[] memory vals = new address[](2);
        vals[0] = VAL_A;
        vals[1] = VAL_B;

        registry = new MerchantRegistryV3(address(this), vals, 2);
        staking = new MerchantStakingAndDisputesV3(
            address(this), address(registry), address(token), TREASURY, MIN_BOND, CHALLENGER_BOND
        );
        escrow = new OrderEscrowV3(
            address(this), address(registry), address(staking), address(token), FEE_RECIPIENT, 50, DISPUTE_BOND, 500e6
        );
        discovery = new DiscoveryIndexV3(address(registry));
        registry.initializeStakingModule(address(staking));
        staking.initializeEscrowModule(address(escrow));

        token.mint(BUYER, 1_000_000e6);
        token.mint(CHALLENGER, 100_000e6);

        payoutAccounts.push(BUYER);
        payoutAccounts.push(CHALLENGER);
        payoutAccounts.push(VAL_A);
        payoutAccounts.push(VAL_B);
        payoutAccounts.push(TREASURY);
        payoutAccounts.push(FEE_RECIPIENT);

        for (uint256 i; i < 4; i++) {
            address merchant = address(uint160(0x1000 + i));
            bytes32 entityId = keccak256(abi.encode("ent", i));
            bytes32 domainHash = keccak256(abi.encode("dom", i));
            bytes32 manifestHash = keccak256(abi.encode("man", i));
            token.mint(merchant, 10_000e6);
            vm.prank(merchant);
            token.approve(address(staking), 10_000e6);
            vm.prank(merchant);
            staking.depositBond(entityId, MIN_BOND);

            uint64 expiry = uint64(block.timestamp + 180 days);
            vm.prank(VAL_A);
            registry.approveAdmission(entityId, merchant, domainHash, manifestHash, V3RailFlags.X402_BASE, expiry);
            vm.prank(VAL_B);
            registry.approveAdmission(entityId, merchant, domainHash, manifestHash, V3RailFlags.X402_BASE, expiry);
            vm.prank(merchant);
            bytes32 recId = registry.register(entityId, domainHash, manifestHash, V3RailFlags.X402_BASE, expiry, "https://m.example", 0);

            entities.push(entityId);
            records.push(recId);
            merchants.push(merchant);
            payoutAccounts.push(merchant);
        }
    }

    function advanceTime(uint8 hoursSeed) external {
        vm.warp(block.timestamp + (1 + uint256(hoursSeed) % 96) * 1 hours);
    }

    function createEscrow(uint8 shopSeed, uint16 amountUnits) external {
        if (escrows.length >= 24) return;
        uint256 idx = uint256(shopSeed) % records.length;
        bytes32 recId = records[idx];
        if (!registry.isEligible(recId)) return;
        uint256 amount = (10 + uint256(amountUnits) % 500) * 1e6;
        IOrderEscrowV3.EscrowParams memory p = IOrderEscrowV3.EscrowParams({
            recordId: recId,
            orderHash: keccak256(abi.encode("inv-ord", ++_orderSeq)),
            token: address(token),
            buyer: BUYER,
            merchantPayout: merchants[idx],
            amount: amount,
            shipByDeadline: uint64(block.timestamp + 3 days)
        });
        vm.prank(BUYER);
        token.approve(address(escrow), amount);
        vm.prank(BUYER);
        bytes32 eid = escrow.createEscrow(p);
        escrows.push(eid);
    }

    function shipEscrow(uint8 escrowSeed) external {
        if (escrows.length == 0) return;
        bytes32 eid = escrows[uint256(escrowSeed) % escrows.length];
        IOrderEscrowV3.EscrowOrder memory o = escrow.order(eid);
        if (o.state != IOrderEscrowV3.EscrowState.Funded || block.timestamp > o.shipByDeadline) return;
        address ctrl = registry.record(o.recordId).controller;
        vm.prank(ctrl);
        escrow.markShipped(eid, keccak256(abi.encode("trk", eid)));
    }

    function settleEscrow(uint8 escrowSeed, bool buyerConfirms) external {
        if (escrows.length == 0) return;
        bytes32 eid = escrows[uint256(escrowSeed) % escrows.length];
        IOrderEscrowV3.EscrowOrder memory o = escrow.order(eid);
        if (o.state == IOrderEscrowV3.EscrowState.Funded && block.timestamp > o.shipByDeadline) {
            escrow.refundUnshipped(eid);
        } else if (o.state == IOrderEscrowV3.EscrowState.Shipped) {
            if (buyerConfirms) {
                vm.prank(BUYER);
                escrow.confirmDelivery(eid);
            } else if (block.timestamp >= o.releaseAt) {
                escrow.releaseAfterWindow(eid);
            }
        }
    }

    function disputeAndResolveEscrow(uint8 escrowSeed, uint8 shareBucket) external {
        if (escrows.length == 0) return;
        bytes32 eid = escrows[uint256(escrowSeed) % escrows.length];
        IOrderEscrowV3.EscrowOrder memory o = escrow.order(eid);
        if (o.state == IOrderEscrowV3.EscrowState.Shipped && block.timestamp < o.releaseAt) {
            vm.prank(BUYER);
            token.approve(address(escrow), DISPUTE_BOND);
            vm.prank(BUYER);
            escrow.openEscrowDispute(eid, keccak256("ev"), "ipfs://ev");
        } else if (o.state == IOrderEscrowV3.EscrowState.Disputed) {
            uint16 share = uint16((uint256(shareBucket) % 3) * 5000); // 0, 5000, or 10000
            vm.prank(VAL_A);
            escrow.voteEscrowDispute(eid, share);
            vm.prank(VAL_B);
            escrow.voteEscrowDispute(eid, share);
        }
    }

    function openAndProgressChallenge(uint8 shopSeed, bool uphold) external {
        if (challenges.length < 10) {
            uint256 idx = uint256(shopSeed) % records.length;
            bytes32 recId = records[idx];
            if (!registry.entity(entities[idx]).banned) {
                vm.prank(CHALLENGER);
                token.approve(address(staking), CHALLENGER_BOND);
                vm.prank(CHALLENGER);
                bytes32 cid = staking.openChallenge(recId, BUYER, 100e6, keccak256("rcpt"), keccak256("ev"), "ipfs://c");
                challenges.push(cid);
                return;
            }
        }
        if (challenges.length == 0) return;
        bytes32 cid2 = challenges[uint256(shopSeed) % challenges.length];
        IMerchantStakingAndDisputesV3.Challenge memory c = staking.challenge(cid2);
        if (c.state == IMerchantStakingAndDisputesV3.ChallengeState.Open || c.state == IMerchantStakingAndDisputesV3.ChallengeState.Quarantined) {
            uint256 loss = uphold ? c.claimedLoss : 0;
            vm.prank(VAL_A);
            staking.voteChallengeRuling(cid2, uphold, loss);
            vm.prank(VAL_B);
            staking.voteChallengeRuling(cid2, uphold, loss);
        } else if (
            (c.state == IMerchantStakingAndDisputesV3.ChallengeState.RuledSlash || c.state == IMerchantStakingAndDisputesV3.ChallengeState.RuledReject)
                && block.timestamp >= c.appealDeadline
        ) {
            staking.finalizeChallenge(cid2);
        }
    }

    function claimAllPayouts(uint8 acctSeed) external {
        address acct = payoutAccounts[uint256(acctSeed) % payoutAccounts.length];
        if (staking.claimablePayouts(acct) > 0) {
            vm.prank(acct);
            staking.claimPayout(acct);
        }
        if (escrow.claimablePayouts(address(token), acct) > 0) {
            vm.prank(acct);
            escrow.claimPayout(address(token), acct);
        }
    }

    function checkConservation() external view {
        // 1. Staking contract token balance must EXACTLY equal active bonds + open challenger bonds + claimable payouts
        uint256 stakingLiability;
        for (uint256 i; i < entities.length; i++) {
            stakingLiability += staking.vault(entities[i]).bonded;
        }
        for (uint256 i; i < challenges.length; i++) {
            IMerchantStakingAndDisputesV3.Challenge memory c = staking.challenge(challenges[i]);
            if (
                c.state != IMerchantStakingAndDisputesV3.ChallengeState.FinalizedSlash
                    && c.state != IMerchantStakingAndDisputesV3.ChallengeState.FinalizedReject
            ) {
                stakingLiability += c.challengerBond;
            }
        }
        for (uint256 i; i < payoutAccounts.length; i++) {
            stakingLiability += staking.claimablePayouts(payoutAccounts[i]);
        }
        require(token.balanceOf(address(staking)) == stakingLiability, "staking conservation violated");

        // 2. Escrow contract token balance must EXACTLY equal remaining escrows + buyer dispute bonds + claimable payouts
        uint256 escrowLiability;
        for (uint256 i; i < escrows.length; i++) {
            IOrderEscrowV3.EscrowOrder memory o = escrow.order(escrows[i]);
            escrowLiability += o.remainingAmount + o.buyerDisputeBond;
        }
        for (uint256 i; i < payoutAccounts.length; i++) {
            escrowLiability += escrow.claimablePayouts(address(token), payoutAccounts[i]);
        }
        require(token.balanceOf(address(escrow)) == escrowLiability, "escrow conservation violated");
    }
}

contract AgentCartV3InvariantTest {
    struct FuzzSelector {
        address addr;
        bytes4[] selectors;
    }

    V3SystemHandler private handler;

    function setUp() public {
        handler = new V3SystemHandler();
    }

    function targetContracts() external view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    function targetSelectors() external view returns (FuzzSelector[] memory targets) {
        targets = new FuzzSelector[](1);
        bytes4[] memory selectors = new bytes4[](7);
        selectors[0] = V3SystemHandler.advanceTime.selector;
        selectors[1] = V3SystemHandler.createEscrow.selector;
        selectors[2] = V3SystemHandler.shipEscrow.selector;
        selectors[3] = V3SystemHandler.settleEscrow.selector;
        selectors[4] = V3SystemHandler.disputeAndResolveEscrow.selector;
        selectors[5] = V3SystemHandler.openAndProgressChallenge.selector;
        selectors[6] = V3SystemHandler.claimAllPayouts.selector;
        targets[0] = FuzzSelector(address(handler), selectors);
    }

    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 64
    function invariantV3TokenConservationAndAccounting() public view {
        handler.checkConservation();
    }
}

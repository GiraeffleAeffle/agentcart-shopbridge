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

interface VmV3 {
    function prank(address sender) external;
    function expectRevert(bytes4 selector) external;
    function expectRevert(bytes calldata data) external;
    function warp(uint256 timestamp) external;
    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
}

/// @notice Realistic ERC-20 + EIP-3009 mock supporting real ECDSA signatures,
/// optional USDT-style void returns, and per-address blacklist simulation.
contract MockStablecoinEIP3009 {
    bytes32 public constant RECEIVE_WITH_AUTH_TYPEHASH = keccak256(
        "ReceiveWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
    );

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => bool) public blacklisted;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function setBlacklisted(address account, bool value) external {
        blacklisted[account] = value;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        if (blacklisted[msg.sender] || blacklisted[to]) return false;
        require(balanceOf[msg.sender] >= amount, "bal");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        if (blacklisted[from] || blacklisted[to]) return false;
        require(allowance[from][msg.sender] >= amount, "allow");
        require(balanceOf[from] >= amount, "bal");
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function authorizationDigest(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                RECEIVE_WITH_AUTH_TYPEHASH,
                block.chainid,
                address(this),
                from,
                to,
                value,
                validAfter,
                validBefore,
                nonce
            )
        );
    }

    function receiveWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        require(msg.sender == to, "caller!=to");
        require(block.timestamp > validAfter && block.timestamp < validBefore, "time");
        require(!authorizationState[from][nonce], "used");
        bytes32 digest = authorizationDigest(from, to, value, validAfter, validBefore, nonce);
        address recovered = ecrecover(digest, v, r, s);
        require(recovered != address(0) && recovered == from, "sig");
        require(!blacklisted[from] && !blacklisted[to], "blacklist");
        require(balanceOf[from] >= value, "bal");
        authorizationState[from][nonce] = true;
        balanceOf[from] -= value;
        balanceOf[to] += value;
    }
}

contract AgentCartV3SuiteTest {
    VmV3 private constant vm = VmV3(address(uint160(uint256(keccak256("hevm cheat code")))));

    address private constant VAL_A = address(0xA1);
    address private constant VAL_B = address(0xB1);
    address private constant VAL_C = address(0xC1);
    address private constant SHOP_ADMIN = address(0x101);
    address private constant SHOP_PAYOUT = address(0x102);
    address private constant SHOP_CONTROLLER_2 = address(0x103);
    address private constant CHALLENGER = address(0x201);
    address private constant CHALLENGER_2 = address(0x202);
    address private constant TREASURY = address(0x301);
    address private constant FEE_RECIPIENT = address(0x302);
    address private constant RELAYER = address(0x401);

    uint256 private constant BUYER_PK = 0xB0B1;
    address private buyer;

    bytes32 private constant ENTITY_1 = keccak256("roastery-gmbh-de");
    bytes32 private constant DOMAIN_1 = keccak256("roastery.example");
    bytes32 private constant DOMAIN_2 = keccak256("tea.roastery.example");
    bytes32 private constant MANIFEST_1 = keccak256("manifest-v1");
    bytes32 private constant MANIFEST_2 = keccak256("manifest-v2");
    uint32 private constant ALL_RAILS = V3RailFlags.STRIPE_MPP | V3RailFlags.X402_BASE | V3RailFlags.UCP | V3RailFlags.ESCROW_ENABLED;

    uint256 private constant MIN_BOND = 500e6;        // 500 USDC
    uint256 private constant CHALLENGER_BOND = 50e6;  // 50 USDC
    uint256 private constant BUYER_DISPUTE_BOND = 10e6;
    uint256 private constant TIER2_MIN_BOND = 1000e6;
    uint16 private constant FEE_BPS = 50;             // 0.50%

    MockStablecoinEIP3009 private usdc;
    MockStablecoinEIP3009 private eurc;
    MerchantRegistryV3 private registry;
    MerchantStakingAndDisputesV3 private staking;
    OrderEscrowV3 private escrow;
    DiscoveryIndexV3 private discovery;

    function setUp() public {
        vm.warp(1_765_000_000);
        buyer = vm.addr(BUYER_PK);

        usdc = new MockStablecoinEIP3009();
        eurc = new MockStablecoinEIP3009();

        address[] memory vals = new address[](3);
        vals[0] = VAL_A;
        vals[1] = VAL_B;
        vals[2] = VAL_C;

        registry = new MerchantRegistryV3(address(this), vals, 2);
        staking = new MerchantStakingAndDisputesV3(
            address(this), address(registry), address(usdc), TREASURY, MIN_BOND, CHALLENGER_BOND
        );
        escrow = new OrderEscrowV3(
            address(this),
            address(registry),
            address(staking),
            address(usdc),
            FEE_RECIPIENT,
            FEE_BPS,
            BUYER_DISPUTE_BOND,
            TIER2_MIN_BOND
        );
        discovery = new DiscoveryIndexV3(address(registry));

        registry.initializeStakingModule(address(staking));
        staking.initializeEscrowModule(address(escrow));

        usdc.mint(SHOP_ADMIN, 5000e6);
        usdc.mint(buyer, 50_000e6);
        usdc.mint(CHALLENGER, 500e6);
        usdc.mint(CHALLENGER_2, 500e6);
        eurc.mint(buyer, 10_000e6);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    function _bondEntity(bytes32 entityId, address depositor, uint256 amount) private {
        vm.prank(depositor);
        usdc.approve(address(staking), amount);
        vm.prank(depositor);
        staking.depositBond(entityId, amount);
    }

    function _admitAndRegister(
        bytes32 entityId,
        address controller,
        bytes32 domainHash,
        bytes32 manifestHash,
        uint32 railMask,
        uint256 erc8004Id
    ) private returns (bytes32 recordId) {
        uint64 expiry = uint64(block.timestamp + 90 days);
        vm.prank(VAL_A);
        registry.approveAdmission(entityId, controller, domainHash, manifestHash, railMask, expiry);
        vm.prank(VAL_B);
        registry.approveAdmission(entityId, controller, domainHash, manifestHash, railMask, expiry);
        vm.prank(controller);
        recordId = registry.register(entityId, domainHash, manifestHash, railMask, expiry, "https://roastery.example/manifest.json", erc8004Id);
    }

    function _setupActiveMerchant() private returns (bytes32 recordId) {
        _bondEntity(ENTITY_1, SHOP_ADMIN, MIN_BOND);
        recordId = _admitAndRegister(ENTITY_1, SHOP_ADMIN, DOMAIN_1, MANIFEST_1, ALL_RAILS, 4242);
    }

    function _createDirectEscrow(bytes32 recordId, bytes32 orderHash, uint256 amount, uint64 shipWindow)
        private
        returns (bytes32 escrowId)
    {
        IOrderEscrowV3.EscrowParams memory p = IOrderEscrowV3.EscrowParams({
            recordId: recordId,
            orderHash: orderHash,
            token: address(usdc),
            buyer: buyer,
            merchantPayout: SHOP_PAYOUT,
            amount: amount,
            shipByDeadline: uint64(block.timestamp) + shipWindow
        });
        vm.prank(buyer);
        usdc.approve(address(escrow), amount);
        vm.prank(buyer);
        escrowId = escrow.createEscrow(p);
    }

    // -------------------------------------------------------------------------
    // 1. Registry: Entity-first multi-domain, threshold snapshot, ERC-8004
    // -------------------------------------------------------------------------

    function testEntityMultiDomainSharedBondAndERC8004Link() public {
        bytes32 rec1 = _setupActiveMerchant();
        // Same entity registers a second domain under the same single stake!
        bytes32 rec2 = _admitAndRegister(ENTITY_1, SHOP_ADMIN, DOMAIN_2, MANIFEST_2, V3RailFlags.STRIPE_MPP, 0);

        require(registry.isEligible(rec1), "rec1 eligible");
        require(registry.isEligible(rec2), "rec2 eligible");
        require(registry.entity(ENTITY_1).activeRecordCount == 2, "2 active records");
        require(registry.entity(ENTITY_1).erc8004AgentId == 4242, "erc8004 linked");
        require(registry.indexedRecordCount() == 2, "2 indexed");

        // Another address cannot squat under ENTITY_1
        uint64 expiry = uint64(block.timestamp + 90 days);
        bytes32 domain3 = keccak256("third.example");
        vm.prank(VAL_A);
        registry.approveAdmission(ENTITY_1, SHOP_CONTROLLER_2, domain3, MANIFEST_1, ALL_RAILS, expiry);
        vm.prank(VAL_B);
        registry.approveAdmission(ENTITY_1, SHOP_CONTROLLER_2, domain3, MANIFEST_1, ALL_RAILS, expiry);
        vm.prank(SHOP_CONTROLLER_2);
        vm.expectRevert(MerchantRegistryV3.NotEntityAdmin.selector);
        registry.register(ENTITY_1, domain3, MANIFEST_1, ALL_RAILS, expiry, "https://third.example/m.json", 0);
    }

    function testRaisingThresholdPreservesPriorAdmissionsWhileRemovingValidatorInvalidates() public {
        bytes32 rec1 = _setupActiveMerchant();
        require(registry.isEligible(rec1), "initially eligible");

        // Raise global threshold from 2 -> 3 via 48h timelock
        bytes32 thAction = registry.thresholdActionHash(3);
        registry.scheduleGovernanceAction(thAction);
        vm.warp(block.timestamp + 48 hours);
        registry.setAttestationThreshold(3);

        // Prior 2-vote admission stays eligible thanks to admittedThreshold snapshot!
        require(registry.isEligible(rec1), "existing admission preserved on threshold raise");

        // Lower threshold back to 2, then remove VAL_A (who signed rec1) -> rec1 drops to 1 active vote < 2!
        bytes32 thDown = registry.thresholdActionHash(2);
        registry.scheduleGovernanceAction(thDown);
        bytes32 rmVal = registry.validatorActionHash(VAL_A, false);
        registry.scheduleGovernanceAction(rmVal);
        vm.warp(block.timestamp + 48 hours);
        registry.setAttestationThreshold(2);
        registry.setValidator(VAL_A, false);

        require(!registry.isEligible(rec1), "removing signer invalidates admission");
    }

    function testGlobalPauseBlocksEligibilityWithoutAllowingMassPruning() public {
        bytes32 rec1 = _setupActiveMerchant();
        bytes32 pauseAction = registry.pauseActionHash(true);
        registry.scheduleGovernanceAction(pauseAction);
        vm.warp(block.timestamp + 48 hours);
        registry.setWritesPaused(true);

        require(!registry.isEligible(rec1), "paused blocks isEligible");
        require(registry.hasRecordEligibility(rec1), "record itself still eligible");
        registry.pruneIneligible(rec1);
        require(registry.indexedRecordCount() == 1, "global pause cannot prune honest shop");
    }

    // -------------------------------------------------------------------------
    // 2. Staking & Bonded Challengers: Fast quarantine, slashing math, appeals
    // -------------------------------------------------------------------------

    function testBondedChallengerFastQuarantineSlashMathAndConcurrentChallenge() public {
        bytes32 rec1 = _setupActiveMerchant();
        bytes32 rec2 = _admitAndRegister(ENTITY_1, SHOP_ADMIN, DOMAIN_2, MANIFEST_2, ALL_RAILS, 0);

        // Open two concurrent challenges (challenger 1 + challenger 2)
        vm.prank(CHALLENGER);
        usdc.approve(address(staking), CHALLENGER_BOND);
        vm.prank(CHALLENGER);
        bytes32 ch1 = staking.openChallenge(
            rec1, buyer, 250e6, keccak256("receipt-1"), keccak256("ev-1"), "ipfs://cid1"
        );

        vm.prank(CHALLENGER_2);
        usdc.approve(address(staking), CHALLENGER_BOND);
        vm.prank(CHALLENGER_2);
        bytes32 ch2 = staking.openChallenge(
            rec2, buyer, 100e6, keccak256("receipt-2"), keccak256("ev-2"), "ipfs://cid2"
        );

        // 2 validators corroborate -> 0-delay quarantine pulls BOTH domains out of discovery immediately!
        vm.prank(VAL_A);
        staking.corroborateFastQuarantine(ch1);
        require(registry.isEligible(rec1), "1 validator alone cannot quarantine");
        vm.prank(VAL_B);
        staking.corroborateFastQuarantine(ch1);
        require(!registry.isEligible(rec1), "rec1 immediately quarantined");
        require(!registry.isEligible(rec2), "sibling rec2 immediately quarantined");

        // Ruling: uphold slash with approvedLoss = 250e6 (<= 60% of 500e6 = 300e6)
        vm.prank(VAL_A);
        staking.voteChallengeRuling(ch1, true, 250e6);
        vm.prank(VAL_B);
        staking.voteChallengeRuling(ch1, true, 250e6);

        // Cannot finalize before 3-day appeal window
        vm.expectRevert(
            abi.encodeWithSelector(
                MerchantStakingAndDisputesV3.AppealWindowOpen.selector, staking.challenge(ch1).appealDeadline
            )
        );
        staking.finalizeChallenge(ch1);

        vm.warp(block.timestamp + 3 days);
        staking.finalizeChallenge(ch1);

        // Verify exact payout math (500e6 slashed + 50e6 challenger bond):
        // Victim = 250e6, Challenger = 50e6 + 125e6 (25%) = 175e6,
        // Arbiters = 50e6 (10%) -> 25e6 each to VAL_A and VAL_B, Treasury = 500 - 250 - 125 - 50 = 75e6
        require(staking.claimablePayouts(buyer) == 250e6, "victim payout");
        require(staking.claimablePayouts(CHALLENGER) == 175e6, "challenger bond + bounty");
        require(staking.claimablePayouts(VAL_A) == 25e6 && staking.claimablePayouts(VAL_B) == 25e6, "arbiter fee");
        require(staking.claimablePayouts(TREASURY) == 75e6, "treasury remainder");
        require(registry.entity(ENTITY_1).banned, "entity banned");

        // Permissionless cleanup frees squatted domains in O(1) per record
        registry.pruneBannedRecord(rec1);
        registry.pruneBannedRecord(rec2);
        require(registry.activeRecordForDomain(DOMAIN_1) == bytes32(0), "domain 1 freed");
        require(registry.activeRecordForDomain(DOMAIN_2) == bytes32(0), "domain 2 freed");
        require(registry.indexedRecordCount() == 0, "index empty");

        // Concurrent challenge 2 still finalizes cleanly with 0 remaining bond and returns CHALLENGER_2's bond!
        vm.prank(VAL_A);
        staking.voteChallengeRuling(ch2, true, 100e6);
        vm.prank(VAL_B);
        staking.voteChallengeRuling(ch2, true, 100e6);
        vm.warp(block.timestamp + 3 days);
        staking.finalizeChallenge(ch2);
        require(staking.claimablePayouts(CHALLENGER_2) == CHALLENGER_BOND, "concurrent challenger bond returned");

        // Pull payouts work cleanly
        vm.prank(CHALLENGER);
        staking.claimPayout(CHALLENGER);
        require(usdc.balanceOf(CHALLENGER) == 500e6 + 125e6, "challenger net +125 USDC bounty");
    }

    function testFrivolousChallengeForfeits70PercentToMerchantAndClearsQuarantine() public {
        bytes32 rec1 = _setupActiveMerchant();

        vm.prank(CHALLENGER);
        usdc.approve(address(staking), CHALLENGER_BOND);
        vm.prank(CHALLENGER);
        bytes32 ch = staking.openChallenge(rec1, buyer, 100e6, keccak256("r"), keccak256("e"), "ipfs://fake");

        vm.prank(VAL_A);
        staking.corroborateFastQuarantine(ch);
        vm.prank(VAL_B);
        staking.corroborateFastQuarantine(ch);
        require(!registry.isEligible(rec1), "quarantined");

        // Arbiters reject frivolous challenge
        vm.prank(VAL_A);
        staking.voteChallengeRuling(ch, false, 0);
        vm.prank(VAL_B);
        staking.voteChallengeRuling(ch, false, 0);
        vm.warp(block.timestamp + 3 days);
        staking.finalizeChallenge(ch);

        // 70% of 50e6 = 35e6 to merchant depositor; 15e6 split between VAL_A & VAL_B (7.5e6 each)
        require(staking.claimablePayouts(SHOP_ADMIN) == 35e6, "merchant compensated");
        require(staking.claimablePayouts(VAL_A) == 7_500_000, "arbiter A fee");
        require(staking.claimablePayouts(VAL_B) == 7_500_000, "arbiter B fee");
        require(registry.isEligible(rec1), "quarantine cleared and merchant eligible again");
    }

    function testMerchantAppealOverturnsSlash() public {
        bytes32 rec1 = _setupActiveMerchant();

        vm.prank(CHALLENGER);
        usdc.approve(address(staking), CHALLENGER_BOND);
        vm.prank(CHALLENGER);
        bytes32 ch = staking.openChallenge(rec1, buyer, 200e6, keccak256("r"), keccak256("e"), "ipfs://ev");

        vm.prank(VAL_A);
        staking.voteChallengeRuling(ch, true, 200e6);
        vm.prank(VAL_B);
        staking.voteChallengeRuling(ch, true, 200e6);

        // Merchant appeals within 3 days
        vm.prank(SHOP_ADMIN);
        staking.appealChallenge(ch, keccak256("proof-of-delivery"), "ipfs://pod");

        // Appeal quorum overturns slash
        vm.prank(VAL_B);
        staking.voteAppealResolution(ch, false, 0);
        vm.prank(VAL_C);
        staking.voteAppealResolution(ch, false, 0);

        require(!registry.entity(ENTITY_1).banned, "not banned after winning appeal");
        require(registry.isEligible(rec1), "restored to eligible");
        require(staking.claimablePayouts(SHOP_ADMIN) == 35e6, "merchant got forfeited challenger bond");
    }

    function testBlacklistedRecipientNeverBlocksSlashOrEscrowResolution() public {
        bytes32 rec1 = _setupActiveMerchant();

        // Blacklist buyer (victim) and SHOP_PAYOUT!
        usdc.setBlacklisted(buyer, true);
        usdc.setBlacklisted(SHOP_PAYOUT, true);

        // Slash still succeeds via pull-based claimablePayouts!
        vm.prank(CHALLENGER);
        usdc.approve(address(staking), CHALLENGER_BOND);
        vm.prank(CHALLENGER);
        bytes32 ch = staking.openChallenge(rec1, buyer, 200e6, keccak256("r"), keccak256("e"), "ipfs://ev");
        vm.prank(VAL_A);
        staking.voteChallengeRuling(ch, true, 200e6);
        vm.prank(VAL_B);
        staking.voteChallengeRuling(ch, true, 200e6);
        vm.warp(block.timestamp + 3 days);
        staking.finalizeChallenge(ch);

        // Blacklisted buyer can claim to an unblacklisted alternate recipient address!
        address cleanWallet = address(0x9999);
        vm.prank(buyer);
        staking.claimPayout(cleanWallet);
        require(usdc.balanceOf(cleanWallet) == 200e6, "claimed safely to clean wallet");
    }

    function testExitBlockedByActiveEscrowAndDropsEligibilityImmediately() public {
        bytes32 rec1 = _setupActiveMerchant();
        bytes32 eid = _createDirectEscrow(rec1, keccak256("ord-1"), 100e6, 3 days);

        // Exit blocked while escrow is active
        vm.prank(SHOP_ADMIN);
        vm.expectRevert(abi.encodeWithSelector(MerchantStakingAndDisputesV3.ExitBlockedByActiveEscrows.selector, 1));
        staking.requestExit(ENTITY_1);

        // Confirm delivery -> escrow closes -> exit request now succeeds and immediately drops eligibility
        vm.prank(buyer);
        escrow.confirmDelivery(eid);
        vm.prank(SHOP_ADMIN);
        staking.requestExit(ENTITY_1);
        require(!registry.isEligible(rec1), "exiting merchant immediately excluded from discovery");

        // Cannot withdraw before 30 days
        uint64 availAt = staking.vault(ENTITY_1).exitAvailableAt;
        vm.prank(SHOP_ADMIN);
        vm.expectRevert(abi.encodeWithSelector(MerchantStakingAndDisputesV3.ExitNotReady.selector, availAt));
        staking.withdrawBond(ENTITY_1, SHOP_ADMIN);

        vm.warp(block.timestamp + 30 days);
        uint256 beforeBal = usdc.balanceOf(SHOP_ADMIN);
        vm.prank(SHOP_ADMIN);
        staking.withdrawBond(ENTITY_1, SHOP_ADMIN);
        require(usdc.balanceOf(SHOP_ADMIN) - beforeBal == MIN_BOND, "full bond withdrawn after delay");
    }

    // -------------------------------------------------------------------------
    // 3. OrderEscrowV3: EIP-3009 x402, auto-refund strikes, disputes, tiers, EURC
    // -------------------------------------------------------------------------

    function testX402EIP3009EscrowHappyPathAndTamperedParamsRevert() public {
        bytes32 rec1 = _setupActiveMerchant();
        IOrderEscrowV3.EscrowParams memory p = IOrderEscrowV3.EscrowParams({
            recordId: rec1,
            orderHash: keccak256("x402-order-1"),
            token: address(usdc),
            buyer: buyer,
            merchantPayout: SHOP_PAYOUT,
            amount: 200e6,
            shipByDeadline: uint64(block.timestamp + 3 days)
        });
        bytes32 nonce = escrow.computeAuthorizationNonce(p);
        uint256 validAfter = block.timestamp - 1;
        uint256 validBefore = block.timestamp + 1 hours;
        bytes32 digest = usdc.authorizationDigest(buyer, address(escrow), p.amount, validAfter, validBefore, nonce);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(BUYER_PK, digest);

        // Malicious relayer trying to redirect merchantPayout fails nonce check!
        IOrderEscrowV3.EscrowParams memory tampered = IOrderEscrowV3.EscrowParams({
            recordId: p.recordId,
            orderHash: p.orderHash,
            token: p.token,
            buyer: p.buyer,
            merchantPayout: RELAYER,
            amount: p.amount,
            shipByDeadline: p.shipByDeadline
        });
        bytes32 tamperedNonce = escrow.computeAuthorizationNonce(tampered);
        vm.prank(RELAYER);
        vm.expectRevert(
            abi.encodeWithSelector(OrderEscrowV3.AuthorizationNonceMismatch.selector, tamperedNonce, nonce)
        );
        escrow.createEscrowWithAuthorization(tampered, validAfter, validBefore, nonce, v, r, s);

        // Honest relayer settles gaslessly in 1 tx
        vm.prank(RELAYER);
        bytes32 eid = escrow.createEscrowWithAuthorization(p, validAfter, validBefore, nonce, v, r, s);
        require(escrow.activeEscrowCount(ENTITY_1) == 1, "active escrow tracked");

        // Merchant marks shipped
        vm.prank(SHOP_ADMIN);
        escrow.markShipped(eid, keccak256("DHL-123456"));

        // Release after 10-day Tier 0 window
        vm.warp(block.timestamp + 10 days);
        escrow.releaseAfterWindow(eid);

        // 0.50% fee on 200e6 = 1e6; merchant receives 199e6
        require(usdc.balanceOf(SHOP_PAYOUT) == 199e6, "merchant net");
        require(usdc.balanceOf(FEE_RECIPIENT) == 1e6, "protocol fee");
        require(escrow.activeEscrowCount(ENTITY_1) == 0, "active count 0");
    }

    function testUnshippedAutoRefundZeroFeeAndTwoStrikesAutoQuarantine() public {
        bytes32 rec1 = _setupActiveMerchant();

        bytes32 e1 = _createDirectEscrow(rec1, keccak256("miss-1"), 150e6, 2 days);
        bytes32 e2 = _createDirectEscrow(rec1, keccak256("miss-2"), 150e6, 2 days);

        // Warp past shipByDeadline -> permissionless 100% refunds with 0 protocol fee
        vm.warp(block.timestamp + 2 days + 1);
        uint256 buyerBefore = usdc.balanceOf(buyer);
        escrow.refundUnshipped(e1);
        require(registry.isEligible(rec1), "1 strike does not auto-quarantine yet");

        escrow.refundUnshipped(e2);
        require(usdc.balanceOf(buyer) - buyerBefore == 300e6, "100% auto-refund with zero fee");
        require(usdc.balanceOf(FEE_RECIPIENT) == 0, "no fee on refund");
        require(!registry.isEligible(rec1), "2nd strike triggers 0-delay auto-quarantine!");
    }

    function testEscrowDisputeBuyerWinVsFrivolousBuyerDispute() public {
        bytes32 rec1 = _setupActiveMerchant();

        // Case A: Buyer disputes legitimately and wins 100%
        bytes32 e1 = _createDirectEscrow(rec1, keccak256("disp-win"), 100e6, 3 days);
        vm.prank(SHOP_ADMIN);
        escrow.markShipped(e1, keccak256("FAKE-TRACK"));
        vm.prank(buyer);
        usdc.approve(address(escrow), BUYER_DISPUTE_BOND);
        vm.prank(buyer);
        escrow.openEscrowDispute(e1, keccak256("empty-box"), "ipfs://empty");

        uint256 buyerBefore = usdc.balanceOf(buyer);
        vm.prank(VAL_A);
        escrow.voteEscrowDispute(e1, 10_000);
        vm.prank(VAL_B);
        escrow.voteEscrowDispute(e1, 10_000);
        require(usdc.balanceOf(buyer) - buyerBefore == 100e6 + BUYER_DISPUTE_BOND, "buyer refunded order + bond");
        (, , uint32 lost,) = staking.entityTrustStats(ENTITY_1);
        require(lost == 1, "merchant received objective escrow strike");

        // Case B: Frivolous buyer dispute (0 bps to buyer) forfeits buyer dispute bond to merchant
        bytes32 e2 = _createDirectEscrow(rec1, keccak256("disp-lose"), 100e6, 3 days);
        vm.prank(SHOP_ADMIN);
        escrow.markShipped(e2, keccak256("REAL-TRACK"));
        vm.prank(buyer);
        usdc.approve(address(escrow), BUYER_DISPUTE_BOND);
        vm.prank(buyer);
        escrow.openEscrowDispute(e2, keccak256("false-claim"), "ipfs://false");

        uint256 merchantBefore = usdc.balanceOf(SHOP_PAYOUT);
        vm.prank(VAL_A);
        escrow.voteEscrowDispute(e2, 0);
        vm.prank(VAL_B);
        escrow.voteEscrowDispute(e2, 0);
        // Merchant receives 99.5e6 (net after 0.5% fee) + 10e6 forfeited buyer dispute bond = 109.5e6
        require(usdc.balanceOf(SHOP_PAYOUT) - merchantBefore == 99_500_000 + BUYER_DISPUTE_BOND, "merchant got net + buyer bond");
    }

    function testTrustGraduatedTiersUnlockUpfrontRollingReserve() public {
        bytes32 rec1 = _setupActiveMerchant();
        (uint8 t0, uint16 u0, uint64 w0) = escrow.merchantTier(ENTITY_1);
        require(t0 == 0 && u0 == 0 && w0 == 10 days, "starts Tier 0");

        // Fulfill 10 orders
        for (uint256 i; i < 10; i++) {
            bytes32 eid = _createDirectEscrow(rec1, keccak256(abi.encode("t1", i)), 10e6, 3 days);
            vm.prank(buyer);
            escrow.confirmDelivery(eid);
        }
        // Still Tier 0 until 30 days age passes
        (uint8 tStill0,,) = escrow.merchantTier(ENTITY_1);
        require(tStill0 == 0, "needs 30 days maturity");

        vm.warp(block.timestamp + 30 days);
        (uint8 t1, uint16 u1, uint64 w1) = escrow.merchantTier(ENTITY_1);
        require(t1 == 1 && u1 == 5000 && w1 == 7 days, "unlocked Tier 1");

        // Top up bond to 1000 USDC and fulfill 40 more orders -> Tier 2 (85% instant on ship, 15% reserve 5 days)
        _bondEntity(ENTITY_1, SHOP_ADMIN, 500e6);
        for (uint256 i; i < 40; i++) {
            bytes32 eid = _createDirectEscrow(rec1, keccak256(abi.encode("t2", i)), 10e6, 3 days);
            vm.prank(buyer);
            escrow.confirmDelivery(eid);
        }
        (uint8 t2, uint16 u2, uint64 w2) = escrow.merchantTier(ENTITY_1);
        require(t2 == 2 && u2 == 8500 && w2 == 5 days, "unlocked Tier 2");

        // Verify Tier 2 order pays 85% immediately on markShipped and holds 15% for 5 days
        bytes32 bigOrder = _createDirectEscrow(rec1, keccak256("tier2-order"), 1000e6, 3 days);
        uint256 merchantBefore = usdc.balanceOf(SHOP_PAYOUT);
        vm.prank(SHOP_ADMIN);
        escrow.markShipped(bigOrder, keccak256("DHL-VIP"));
        // 85% of 1000e6 = 850e6; 0.5% fee = 4.25e6; net = 845.75e6
        require(usdc.balanceOf(SHOP_PAYOUT) - merchantBefore == 845_750_000, "85% upfront net released");
        require(escrow.order(bigOrder).remainingAmount == 150e6, "15% rolling reserve held");

        vm.warp(block.timestamp + 5 days);
        escrow.releaseAfterWindow(bigOrder);
        // Remaining 150e6 - 0.75e6 fee = 149.25e6 -> total net = 995e6
        require(usdc.balanceOf(SHOP_PAYOUT) - merchantBefore == 995e6, "full net released after 5d");
    }

    function testMultiTokenEscrowSupportsEURC() public {
        bytes32 rec1 = _setupActiveMerchant();

        // Allowlist EURC via 48h timelock
        bytes32 action = escrow.tokenActionHash(address(eurc), true);
        escrow.scheduleGovernanceAction(action);
        vm.warp(block.timestamp + 48 hours);
        escrow.setAllowedToken(address(eurc), true);

        IOrderEscrowV3.EscrowParams memory p = IOrderEscrowV3.EscrowParams({
            recordId: rec1,
            orderHash: keccak256("eurc-order"),
            token: address(eurc),
            buyer: buyer,
            merchantPayout: SHOP_PAYOUT,
            amount: 100e6,
            shipByDeadline: uint64(block.timestamp + 3 days)
        });
        vm.prank(buyer);
        eurc.approve(address(escrow), 100e6);
        vm.prank(buyer);
        bytes32 eid = escrow.createEscrow(p);
        vm.prank(buyer);
        escrow.confirmDelivery(eid);

        require(eurc.balanceOf(SHOP_PAYOUT) == 99_500_000, "EURC merchant payout");
        require(eurc.balanceOf(FEE_RECIPIENT) == 500_000, "EURC fee");
    }

    // -------------------------------------------------------------------------
    // 4. DiscoveryIndexV3: Region + Category Buckets, RailMask, Quarantine Prune
    // -------------------------------------------------------------------------

    function testDiscoveryBucketsRailMaskAndPermissionlessPruneOnQuarantine() public {
        bytes32 rec1 = _setupActiveMerchant();
        bytes32 bucketA = keccak256(abi.encode("coffee", "DE"));
        bytes32 bucketB = keccak256(abi.encode("tea", "DE"));
        bytes32[] memory buckets = new bytes32[](2);
        if (bucketA < bucketB) {
            buckets[0] = bucketA;
            buckets[1] = bucketB;
        } else {
            buckets[0] = bucketB;
            buckets[1] = bucketA;
        }

        vm.prank(SHOP_ADMIN);
        discovery.publish(rec1, MANIFEST_1, buckets);
        require(discovery.isCurrent(rec1), "bucket state current");
        require(discovery.bucketCount(buckets[0]) == 1, "1 entry in bucket 0");

        (bytes32 rid, uint64 gen, uint32 mask) = discovery.bucketEntryAt(buckets[0], 0);
        require(rid == rec1 && gen == 1 && (mask & V3RailFlags.X402_BASE) != 0, "entry exposes railMask");

        // Trigger quarantine via bonded challenge -> permissionless prune immediately removes buckets!
        vm.prank(CHALLENGER);
        usdc.approve(address(staking), CHALLENGER_BOND);
        vm.prank(CHALLENGER);
        bytes32 ch = staking.openChallenge(rec1, buyer, 100e6, keccak256("r"), keccak256("e"), "ipfs://e");
        vm.prank(VAL_A);
        staking.corroborateFastQuarantine(ch);
        vm.prank(VAL_B);
        staking.corroborateFastQuarantine(ch);

        discovery.prune(rec1);
        require(discovery.bucketCount(buckets[0]) == 0 && discovery.bucketCount(buckets[1]) == 0, "pruned on quarantine");
    }
}

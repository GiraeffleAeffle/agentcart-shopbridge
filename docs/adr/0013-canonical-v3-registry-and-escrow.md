# ADR 0013: Canonical Single-Chain V3 Registry, Bonded Challengers, And Delivery-Gated Escrow

## Status

Proposed. Supersedes the payment-profile-local multi-registry topology of
[ADR 0012](0012-production-registry-network-and-governance.md) for new V3
deployments while keeping V1/V2 immutable deployments and tests intact.

## Context

ADR 0012 coupled the merchant registry network to each payment rail (a Tempo
registry for Tempo MPP and an Ethereum registry for x402). In practice that
coupling introduces four structural weaknesses for building a credibly neutral,
anti-fraud merchant discovery system:

1. **Fragmented stake and reputation:** Merchants must register and post bonds
   separately per payment network, splitting both economic skin-in-the-game and
   verified fulfillment history.
2. **Credible neutrality and light-client mismatch:** Tempo is optimized as a
   fast institutional payment rail rather than a credibly neutral registry court,
   and lacks a permissionless verified light client.
3. **EIP-170 contract ceiling:** Packing identity, validator governance, ERC-20
   custody, slashing, appeals, and discovery indexing into a single V2 contract
   reaches 24,533 bytes (43 bytes below the 24,576-byte runtime limit), leaving
   no headroom for bonded-challenger disputes or order escrow.
4. **Economic mismatch between bond size and fraud volume:** A flat registry
   bond (for example $250-$500) cannot alone deter a scammer collecting thousands
   of dollars of orders in one weekend before arbitration finishes.

## Decision

Adopt a **modular four-contract V3 architecture** deployed on **one canonical,
Ethereum-aligned L2 (Base Mainnet; Base Sepolia for staging)** while treating
payment protocols (`stripe-mpp`, `x402-base`, `tempo-mpp`, `ucp`, `acp`) as
rail options advertised by each merchant's verified manifest:

1. **`MerchantRegistryV3` (`contracts/v3/MerchantRegistryV3.sol`):**
   - Entity-first ownership (`entityId`) binding one legal business identity to
     1..N domain records, one shared stake vault, and one ban/quarantine state.
   - Rail-agnostic `manifestHash` plus on-chain `railMask` bitfield so one
     registration covers Stripe MPP, x402 USDC/EURC, Tempo MPP, UCP, and ACP.
   - Optional `erc8004AgentId` pointer for ERC-8004 Identity/Reputation
     interoperability.
   - Admission threshold snapshotting (`admittedThreshold`) and a 0-delay
     `setEntityQuarantine` hook controlled by `MerchantStakingAndDisputesV3`.
2. **`MerchantStakingAndDisputesV3` (`contracts/v3/MerchantStakingAndDisputesV3.sol`):**
   - Entity-level ERC-20 bond vault (USDC/EURC) with pull-based
     `claimablePayouts` (blacklisted recipients can never DoS slashing or
     refunds) and a 30-day exit delay frozen while challenges or escrows remain
     active.
   - **Permissionless bonded challengers:** Anyone (buyers, automated
     watchdogs, competing merchants) can post an anti-spam challenger bond and
     cryptographic receipt/evidence hashes to open a challenge.
   - **0-delay fast quarantine:** Corroborated challenges (`k`-of-`N`
     validators/watchdogs) or repeated objective escrow strikes immediately
     quarantine the entity out of buyer discovery while arbitration proceeds.
   - **Anti-collusion slash economics:** Upheld slashes compensate the victim
     first, return the challenger bond plus a 25% bounty, pay arbiters a capped
     10% resolution fee, and route the remainder to an insurance/burn sink so
     arbiters never profit by framing honest merchants. Rejected frivolous
     challenges forfeit 70% of the challenger bond directly to the targeted
     merchant.
3. **`OrderEscrowV3` (`contracts/v3/OrderEscrowV3.sol`):**
   - Layer 2 per-order buyer protection for x402 USDC/EURC checkout (supporting
     both direct `approve` + `createEscrow` and gas-efficient single-tx
     EIP-3009 `createEscrowWithAuthorization`).
   - Objective auto-refund: if a merchant fails to commit tracking (`markShipped`)
     before `shipByDeadline`, the buyer claims a 100% permissionless refund and
     an objective strike is recorded on `MerchantStakingAndDisputesV3`.
   - Trust-graduated payout release: new merchants have 100% held until delivery
     confirmation or release window expiry; proven and established merchants
     unlock partial upfront release on shipment (rolling reserve) and shorter
     windows.
   - Optional capped protocol fee (`protocolFeeBps <= 200`, e.g. 50 bps) taken
     only on successful merchant releases (never on buyer refunds).
4. **`DiscoveryIndexV3` (`contracts/v3/DiscoveryIndexV3.sol`):**
   - Preserves V2's O(1) swap-removal storage sets, bounded `MAX_CATEGORY_COUNT`,
     uniform finalized-block sampling, and permissionless `prune()`.
   - Adds composite `(categoryHash, regionCode)` buckets and inline `railMask`
     filtering so buyer agents sample only merchants that ship to their region
     and support their payment rail without trusting centralized rankings.

## Consequences

- **No double registration or split bonds:** Merchants enroll once on Base and
  advertise every payment rail they accept (including Stripe/card MPP, x402
  USDC/EURC, and optional Tempo MPP).
- **Two-layer accountability:** Stripe Connect rolling reserves protect card
  checkouts, `OrderEscrowV3` protects x402 checkouts, and
  `MerchantStakingAndDisputesV3` enforces cross-rail registry bans and victim
  compensation.
- **Ample EIP-170 headroom:** Each V3 contract stays well below half of the
  24,576-byte runtime limit, eliminating the V2 bytecode bottleneck.
- **Backward compatibility:** Existing immutable V1 and V2 contracts, tests,
  and Moderato staging evidence remain untouched; migration to V3 follows an
  explicit successor-registry overlap window.

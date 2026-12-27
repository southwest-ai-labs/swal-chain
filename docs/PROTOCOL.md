# `swal-chain` Protocol & Tokenomics Specification (v0.5.0)

This document describes the v0.5.0 protocol, security, and tokenomics invariants implemented in `swal-chain`.

## 1. Sovereign App-Chain Architecture

`swal-chain` is a standalone sovereign Rust app-chain with no EVM or Solidity dependency. Any external bridge serves only as secondary liquidity (`USDC_BRIDGED`), never as the canonical ledger.

- **Implementation guarantees:**
  - Rust Edition 2024, `#![forbid(unsafe_code)]`, and deterministic `u128` checked integer arithmetic (no floating-point math for balances, splits, vesting, or AMM pricing).
  - Deterministic chain replay and verification (`verify_chain`), append-only WAL with checksummed snapshots, automatic quarantine of corrupted entries, and fail-closed `DegradedReadOnly` storage fallback.
  - **`wasm` feature:** The pure ledger core (`types`, `crypto`, `vesting`, `amm`, `governance`, `marketplace`, `state`) compiles with `--no-default-features --features wasm` without `tokio`, `axum`, or `std::fs` for browser/PWA environments and `swal-vault-signer`.
  - **Zero PII on-chain:** Private business data, embeddings, photos, videos, and `.swalpack` payloads stay off-chain, held by the data host. Only cryptographic hashes, attestations, metadata, and access receipts are stored on-chain.

## 2. Fixed Supply & Deflationary `$SWAL` (`SUPPLY_CAP`)

- **Hard supply cap (`SUPPLY_CAP`):** `1,000,000,000 $SWAL` (`1_000_000_000_000_000` micro-SWAL; `SWAL_UNIT = 1_000_000`, 6 decimals).
- **Zero minting:** There is no minting variant in `TxPayload`. All `$SWAL` is allocated at genesis.
- **Strictly deflationary invariant:**

  ```text
  circulating_swal + total_burned == genesis_allocated <= SUPPLY_CAP
  ```


## 3. Soulbound Karma Reputation

Karma is a non-transferable on-chain reputation score bounded to basis points (`BasisPoints`, `0..=10_000` bps):

- **Non-transferable:** `TransferKarma` deterministically fails with `KarmaNonTransferable`.
- **Zero-fee attestation threshold:** Accounts with `karma >= 1_000` bps (`ZERO_FEE_KARMA_THRESHOLD`) are exempt from burning `1 $SWAL` (`ATTESTATION_FEE_SWAL = 1_000_000` micro-SWAL) when submitting `AttestEvent` or `DelegatedAttestEvent`.
- **Anti-Sybil issuance:** `AttestEvent` never self-grants Karma. Karma can only be credited through `CreditVerifiedWork` co-signed by the M-of-N `AuthoritySet` multisig, capped at `DEFAULT_MAX_KARMA_PER_EPOCH = 500` bps per epoch (`DEFAULT_EPOCH_BLOCKS = 100`).
- **Slashing & honeypot defense:** Multisig `SlashKarma` or interaction with a configured `honeypot_accounts` trap by a delegated account/agent zeroes the account's Karma (`0`) and invalidates active delegations in the same block (anti-TOCTOU).

## 4. Genesis-Locked `IncentivePool`

The `IncentivePool` is funded at genesis inside `SUPPLY_CAP` and governed strictly by protocol rules:

- **Non-withdrawable:** `WithdrawIncentivePool` always fails with `IncentivePoolNonWithdrawable`. Neither founders nor the M-of-N multisig can manually withdraw or redirect pool funds.
- **Algorithmic release:** Funds are released exclusively on `CreditVerifiedWork` (verified app usage or opt-in data contribution), weighted by the recipient's Karma:

  ```text
  reward = base_reward_swal * karma_bps / 10_000
  ```

  Releases are bounded per epoch by `max_per_epoch` (default `DEFAULT_MAX_INCENTIVE_PER_EPOCH = 100_000_000_000` micro-SWAL).
- **Clean depletion without inflation:** When `balance == 0` or `reward > balance`, the transaction fails with `IncentivePoolDepleted` rather than minting tokens.
- **Organic replenishment:** The pool automatically receives **2%** (`200` bps) of every `DataMarketplace` sale.

## 5. Sovereign `DataMarketplace`

The on-chain `DataMarketplace` stores dataset listings (`dataset_id`, `creator`, `content_hash`, `price_swal`, `resource_kind`) and immutable `AccessReceipt`s while keeping encrypted payloads off-chain:

- **Exact `u128` revenue split on `BuyDatasetAccess { dataset_id }`:**
  - **90%** (`MARKETPLACE_CREATOR_BPS = 9_000` bps) to the dataset creator.
  - **8%** (`MARKETPLACE_BURN_BPS = 800` bps) permanently burned (`total_burned`).
  - **2%** (`MARKETPLACE_POOL_BPS = 200` bps) returned to the genesis-locked `IncentivePool`.
- **Purchase guards:** a creator cannot buy its own dataset (`SelfPurchase`), and a `content_hash` listed by one creator cannot be listed by another (`DatasetContentAlreadyListed`). The second rule compares hashes only: the same data encrypted again has a different hash and is not detected.
- **Not implemented yet:** any account can list a dataset, sales settle immediately, and there is no refund or dispute process.
- **Off-chain sandbox access verification:** Before releasing decryption keys, a data host queries `swal-node` at:

  ```http
  GET /v1/marketplace/access/{dataset_id}/{buyer}
  ```

  and verifies the returned on-chain `AccessReceipt`.

## 6. Native `SWAL/USDC_BRIDGED` AMM

`swal-chain` includes a native constant-product (`x * y = k`) AMM implemented in exact `u128` integer arithmetic:

- **Swap fee:** **0.30%** total (`AMM_TOTAL_FEE_BPS = 30`), split evenly into **0.15%** (`15` bps) retained for liquidity providers and **0.15%** (`15` bps) burned (`AMM_HALF_FEE_BPS = 15`).
- **Price impact circuit breaker:** Swaps exceeding **10%** (`DEFAULT_MAX_PRICE_IMPACT_BPS = 1_000` bps) price impact within a block are rejected with `PriceImpactCircuitBreaker`.
- **Offline bridge queue:** Bridge withdrawal requests are recorded in `PendingBridgeSettlement` when the external bridge is offline.

## 7. Mandatory Linear Vesting

Accounts may carry a `VestingSchedule` with `total`, `cliff_height`, and `end_height`:

- Vesting is enforced directly in ledger state on every `$SWAL` debit (`debit_swal`), rejecting spends that exceed unlocked `spendable_swal` with `VestingLocked`.
- Linear unlocking between `cliff_height` and `end_height` is computed using exact `u128` integer division/remainder decomposition without floating-point arithmetic.

## 8. Hybrid Post-Quantum Cryptography & Session Delegation

`swal-chain` pairs classical Ed25519 with NIST FIPS 204 post-quantum ML-DSA-65:

- **Pinned PQ implementation:** `ml-dsa = "=0.1.3"` (`ML_DSA_65_PUBLIC_KEY_LEN = 1952` bytes, `ML_DSA_65_SIG_LEN = 3309` bytes, `ML_DSA_65_SEED_LEN = 32` bytes).
- **Hardware root of trust & signer isolation:** Master Ed25519 + ML-DSA-65 keys remain inside the hardware vault (`SWAL Vault`, using the workspace [`swal-vault-signer`](../vault-signer/README.md) crate). High-value operations (`TransferSwal`, `TransferUsdc`, `AmmSwap`, `ListDataset`, `BuyDatasetAccess`, `RequestBridgeWithdraw`, `RegisterHybridKey`, `RevokeDelegation`) require explicit user confirmation.
- **Scoped `SessionDelegation` for PWAs:** Offline-first PWAs operate with ephemeral keys authorized by a hybrid-signed `SessionDelegation` bounded by `allowed_app`, `max_karma_txs`, and `expires_at_height`. Delegations are strictly restricted to `DelegatedAttestEvent` (prohibited for transfers, AMM swaps, or marketplace actions) and are immediately invalidated on revocation or honeypot trigger (anti-TOCTOU).

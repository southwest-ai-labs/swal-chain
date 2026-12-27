use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::amm::{AmmPool, PendingBridgeSettlement, SwapDirection};
use crate::crypto::{
    AppSource, Fips204MlDsa65Verifier, ML_DSA_65_PUBLIC_KEY_LEN, PqVerifier, SignatureSuite,
    TxPayload, UnverifiedTx, VerifiedTx, block_header_signing_bytes, compute_merkle_root,
    governance_action_message, sha256_domain,
};
use crate::governance::{AuthoritySet, GovernanceApproval, PauseFlags, SecurityAlert};
use crate::marketplace::{
    AccessReceipt, DatasetListing, compute_sale_split, validate_resource_kind,
};
use crate::types::{
    ATTESTATION_FEE_SWAL, AccountId, BPS_DENOM, BasisPoints, BlockHeight, ChainId,
    DEFAULT_EPOCH_BLOCKS, DEFAULT_MAX_INCENTIVE_PER_EPOCH, DEFAULT_MAX_KARMA_PER_EPOCH, Hash32,
    MicroSwal, MicroUsdc, Nonce, SUPPLY_CAP, SwalError,
};
use crate::vesting::VestingSchedule;

/// Per-account deterministic state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountState {
    pub nonce: Nonce,
    pub swal_balance: MicroSwal,
    pub usdc_balance: MicroUsdc,
    /// Soulbound reputation in basis points (`0..=10_000`).
    pub karma: BasisPoints,
    /// Whether this account is a governance-verified commercial operator.
    pub is_verified_operator: bool,
    /// Marks ephemeral PWA / agent delegate accounts for automatic honeypot slashing.
    pub is_delegated_agent: bool,
    /// Optional NIST FIPS 204 ML-DSA-65 public key (1,952 bytes) enabling mandatory hybrid PQC.
    pub ml_dsa_65_pubkey: Option<Vec<u8>>,
    /// Block height when this account was last slashed (Anti-TOCTOU delegation invalidation).
    pub slashed_at_height: Option<BlockHeight>,
    /// Explicitly revoked `SessionDelegation` IDs.
    pub revoked_delegations: BTreeSet<Hash32>,
    /// Usage counter per `SessionDelegation` ID (`used <= max_karma_txs`).
    pub delegation_usage: BTreeMap<Hash32, u32>,
    /// Epoch tracking for per-epoch Karma cap enforcement.
    pub karma_epoch_index: u64,
    pub karma_earned_in_epoch: u64,
    pub vesting: Option<VestingSchedule>,
}

impl AccountState {
    pub fn spendable_swal(&self, current_height: BlockHeight) -> Result<MicroSwal, SwalError> {
        let locked = match &self.vesting {
            Some(v) => v.locked_amount(current_height)?,
            None => MicroSwal::ZERO,
        };
        Ok(self.swal_balance.saturating_sub(locked))
    }

    /// Deducts `amount` micro-SWAL, enforcing vesting locks and recording verifiable withdrawals.
    fn debit_swal(
        &mut self,
        amount: MicroSwal,
        current_height: BlockHeight,
    ) -> Result<(), SwalError> {
        if amount > self.swal_balance {
            return Err(SwalError::InsufficientBalance {
                needed: amount.get(),
                available: self.swal_balance.get(),
            });
        }
        let locked = match &self.vesting {
            Some(v) => v.locked_amount(current_height)?,
            None => MicroSwal::ZERO,
        };
        let spendable = self.swal_balance.saturating_sub(locked);
        if amount > spendable {
            return Err(SwalError::VestingLocked {
                needed: amount.get(),
                spendable: spendable.get(),
                locked: locked.get(),
            });
        }

        let balance_after = self.swal_balance.checked_sub(amount)?;
        if let Some(vesting) = self.vesting.as_mut() {
            let already_withdrawn = vesting.total_withdrawn()?;
            let remaining_principal = vesting.total.saturating_sub(already_withdrawn);
            if balance_after < remaining_principal {
                let drawn_from_vested = remaining_principal.checked_sub(balance_after)?;
                vesting.record_withdrawal(current_height, drawn_from_vested)?;
            }
        }
        self.swal_balance = balance_after;
        Ok(())
    }

    fn credit_karma_with_epoch_cap(
        &mut self,
        delta: BasisPoints,
        current_height: BlockHeight,
        epoch_length: u64,
        max_karma_per_epoch: BasisPoints,
    ) -> Result<(), SwalError> {
        let epoch_idx = if epoch_length == 0 {
            0
        } else {
            current_height
                .get()
                .checked_div(epoch_length)
                .ok_or(SwalError::ArithmeticOverflow)?
        };
        if epoch_idx != self.karma_epoch_index {
            self.karma_epoch_index = epoch_idx;
            self.karma_earned_in_epoch = 0;
        }
        let next_earned = self
            .karma_earned_in_epoch
            .checked_add(delta.get())
            .ok_or(SwalError::ArithmeticOverflow)?;
        if next_earned > max_karma_per_epoch.get() {
            return Err(SwalError::KarmaEpochCapExceeded {
                earned: self.karma_earned_in_epoch,
                requested: delta.get(),
                cap: max_karma_per_epoch.get(),
            });
        }
        self.karma_earned_in_epoch = next_earned;
        self.karma = self.karma.saturating_add_capped(delta, BasisPoints::MAX);
        Ok(())
    }
}

/// On-chain record of an attested commercial operation batch (hash only, zero PII).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationRecord {
    pub submitter: AccountId,
    pub app: AppSource,
    pub batch_hash: Hash32,
    pub record_count: u32,
    pub event_timestamp: u64,
    pub block_height: BlockHeight,
    pub fee_burned: MicroSwal,
}

/// Signed block header with mandatory proposer signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub height: BlockHeight,
    pub prev_hash: Hash32,
    pub state_root: Hash32,
    pub tx_merkle_root: Hash32,
    pub timestamp: u64,
    pub proposer: AccountId,
    pub proposer_signature: SignatureSuite,
}

impl BlockHeader {
    #[must_use]
    pub fn signing_bytes(&self, chain_id: ChainId) -> Vec<u8> {
        block_header_signing_bytes(
            chain_id,
            self.height,
            self.prev_hash,
            self.state_root,
            self.tx_merkle_root,
            self.timestamp,
            self.proposer,
        )
    }

    #[must_use]
    pub fn hash(&self) -> Hash32 {
        let mut h = Sha256::new();
        h.update(b"SWAL_SEALED_HDR_V2");
        h.update(self.height.get().to_le_bytes());
        h.update(self.prev_hash.as_bytes());
        h.update(self.state_root.as_bytes());
        h.update(self.tx_merkle_root.as_bytes());
        h.update(self.timestamp.to_le_bytes());
        h.update(self.proposer.as_bytes());
        let mut sig_buf = Vec::new();
        self.proposer_signature.encode_canonical(&mut sig_buf);
        h.update(&sig_buf);
        Hash32(h.finalize().into())
    }
}

/// Typestate Stage 1: Unsealed block assembled after executing all `VerifiedTx`.
#[derive(Debug, Clone)]
pub struct DraftBlock {
    chain_id: ChainId,
    height: BlockHeight,
    prev_hash: Hash32,
    timestamp: u64,
    transactions: Vec<UnverifiedTx>,
    tx_merkle_root: Hash32,
    state_root: Hash32,
    candidate_state: SwalState,
}

impl DraftBlock {
    /// Typestate transition: `DraftBlock -> SealedBlock`.
    /// Verifies that `proposer_key` belongs to the active `AuthoritySet` and signs the header.
    pub fn seal(self, proposer_key: &SigningKey) -> Result<(SealedBlock, SwalState), SwalError> {
        let proposer = AccountId(proposer_key.verifying_key().to_bytes());
        if !self.candidate_state.authorities.contains(&proposer) {
            return Err(SwalError::Unauthorized);
        }

        let preimage = block_header_signing_bytes(
            self.chain_id,
            self.height,
            self.prev_hash,
            self.state_root,
            self.tx_merkle_root,
            self.timestamp,
            proposer,
        );
        let proposer_signature = SignatureSuite::sign_ed25519(proposer_key, &preimage);
        let header = BlockHeader {
            height: self.height,
            prev_hash: self.prev_hash,
            state_root: self.state_root,
            tx_merkle_root: self.tx_merkle_root,
            timestamp: self.timestamp,
            proposer,
            proposer_signature,
        };
        let hash = header.hash();
        let sealed = SealedBlock {
            header,
            transactions: self.transactions,
            hash,
        };
        Ok((sealed, self.candidate_state))
    }
}

/// Typestate Stage 2: Cryptographically sealed block ready for persistence and P2P broadcast.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedBlock {
    pub header: BlockHeader,
    pub transactions: Vec<UnverifiedTx>,
    pub hash: Hash32,
}

impl SealedBlock {
    /// Verifies proposer authorization, proposer Ed25519 signature, Merkle root, and block hash.
    pub fn verify_seal(
        &self,
        chain_id: ChainId,
        authorities: &AuthoritySet,
    ) -> Result<(), SwalError> {
        if !authorities.contains(&self.header.proposer) {
            return Err(SwalError::ChainCorruption {
                height: self.header.height.get(),
                reason: "proposer is not in active authority set".into(),
            });
        }
        let preimage = self.header.signing_bytes(chain_id);
        self.header
            .proposer_signature
            .verify_strict(&self.header.proposer, &preimage)
            .map_err(|_| SwalError::ChainCorruption {
                height: self.header.height.get(),
                reason: "invalid proposer block signature".into(),
            })?;
        let expected_merkle = compute_merkle_root(chain_id, &self.transactions);
        if self.header.tx_merkle_root != expected_merkle {
            return Err(SwalError::ChainCorruption {
                height: self.header.height.get(),
                reason: "tx_merkle_root mismatch".into(),
            });
        }
        if self.hash != self.header.hash() {
            return Err(SwalError::ChainCorruption {
                height: self.header.height.get(),
                reason: "block hash mismatch".into(),
            });
        }
        Ok(())
    }
}

/// Genesis-locked `$SWAL` incentive reserve.
///
/// Protocol invariants:
/// - Funded exclusively at genesis (within `SUPPLY_CAP`) and replenished by 2% of `Xavier`
///   `DataMarketplace` sales.
/// - Cannot be manually withdrawn or transferred by any account or multisig.
/// - Releases `$SWAL` automatically only via `CreditVerifiedWork`, weighted by the target's
///   Karma (`reward = base_reward_swal * karma / 10_000`) and strictly bounded by `max_per_epoch`.
/// - When depleted (`0`), reward release fails cleanly without minting or inflating supply.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncentivePool {
    pub balance: MicroSwal,
    pub max_per_epoch: MicroSwal,
    pub current_epoch_index: u64,
    pub released_in_epoch: MicroSwal,
}

impl IncentivePool {
    #[must_use]
    pub const fn new(balance: MicroSwal, max_per_epoch: MicroSwal) -> Self {
        Self {
            balance,
            max_per_epoch,
            current_epoch_index: 0,
            released_in_epoch: MicroSwal::ZERO,
        }
    }

    /// Computes Karma-weighted `$SWAL` reward: `base_reward_swal * karma / MAX_BPS`.
    pub fn compute_karma_weighted_reward(
        base_reward_swal: MicroSwal,
        karma: BasisPoints,
    ) -> Result<MicroSwal, SwalError> {
        if base_reward_swal == MicroSwal::ZERO {
            return Ok(MicroSwal::ZERO);
        }
        let weighted = base_reward_swal
            .get()
            .checked_mul(u128::from(karma.get()))
            .ok_or(SwalError::ArithmeticOverflow)?
            .checked_div(BPS_DENOM)
            .ok_or(SwalError::ArithmeticOverflow)?;
        Ok(MicroSwal::new(weighted))
    }

    /// Releases `reward` micro-SWAL from the locked pool respecting the per-epoch cap
    /// and never minting beyond the available pool balance.
    pub fn release_for_verified_work(
        &mut self,
        reward: MicroSwal,
        current_height: BlockHeight,
        epoch_length: u64,
    ) -> Result<MicroSwal, SwalError> {
        if reward == MicroSwal::ZERO {
            return Ok(MicroSwal::ZERO);
        }
        let epoch_idx = if epoch_length == 0 {
            0
        } else {
            current_height
                .get()
                .checked_div(epoch_length)
                .ok_or(SwalError::ArithmeticOverflow)?
        };
        if epoch_idx != self.current_epoch_index {
            self.current_epoch_index = epoch_idx;
            self.released_in_epoch = MicroSwal::ZERO;
        }
        if self.balance == MicroSwal::ZERO || reward > self.balance {
            return Err(SwalError::IncentivePoolDepleted {
                requested: reward.get(),
                available: self.balance.get(),
            });
        }
        let next_released = self.released_in_epoch.checked_add(reward)?;
        if next_released > self.max_per_epoch {
            return Err(SwalError::IncentiveEpochCapExceeded {
                released: self.released_in_epoch.get(),
                requested: reward.get(),
                cap: self.max_per_epoch.get(),
            });
        }
        self.balance = self.balance.checked_sub(reward)?;
        self.released_in_epoch = next_released;
        Ok(reward)
    }

    /// Replenishes the locked pool from the 2% `Xavier` marketplace return.
    pub fn replenish_from_marketplace(&mut self, amount: MicroSwal) -> Result<(), SwalError> {
        self.balance = self.balance.checked_add(amount)?;
        Ok(())
    }
}

/// Genesis allocation entry.
#[derive(Debug, Clone)]
pub struct GenesisAccount {
    pub account_id: AccountId,
    pub swal_balance: MicroSwal,
    pub usdc_balance: MicroUsdc,
    pub karma: BasisPoints,
    pub is_verified_operator: bool,
    pub vesting: Option<VestingSchedule>,
}

/// Complete deterministic ledger state (`BTreeMap` / `BTreeSet` everywhere for canonical `state_root`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwalState {
    pub chain_id: ChainId,
    pub authorities: AuthoritySet,
    pub pause_flags: PauseFlags,
    pub epoch_length: u64,
    pub max_karma_per_epoch: BasisPoints,
    pub circulating_swal: MicroSwal,
    pub total_burned: MicroSwal,
    pub accounts: BTreeMap<AccountId, AccountState>,
    pub attestations: BTreeMap<Hash32, AttestationRecord>,
    pub amm: AmmPool,
    pub pending_bridge_settlements: BTreeMap<u64, PendingBridgeSettlement>,
    pub next_settlement_id: u64,
    /// Active honeypot trap addresses triggering immediate security alerts and agent auto-slashing.
    pub honeypot_accounts: BTreeSet<AccountId>,
    /// Deterministic security alert log committed in `state_root`.
    pub security_alerts: BTreeMap<u64, SecurityAlert>,
    pub next_alert_id: u64,
    /// Protocol-locked `$SWAL` reserve for Karma-weighted `CreditVerifiedWork` rewards.
    pub incentive_pool: IncentivePool,
    /// On-chain metadata listings for `Xavier` sovereign datasets (zero private data on-chain).
    pub datasets: BTreeMap<Hash32, DatasetListing>,
    /// Nested hex-keyed access receipts (`dataset_id -> buyer -> AccessReceipt`) for JSON compatibility.
    pub access_receipts: BTreeMap<Hash32, BTreeMap<AccountId, AccessReceipt>>,
    /// Consumed governance action digests mapped to their inclusive `expires_at_height`.
    /// Entries may only be pruned once `block_height > expires_at_height`.
    pub consumed_governance_actions: BTreeMap<Hash32, BlockHeight>,
    /// Permanently consumed `work_proof_hash` values credited via `CreditVerifiedWork`.
    pub consumed_work_proofs: BTreeSet<Hash32>,
}

impl SwalState {
    /// Verifies an `UnverifiedTx` against the sender's registered signature suite
    /// (enforcing hybrid Ed25519+ML-DSA-65 whenever `ml_dsa_65_pubkey` is registered).
    pub fn verify_tx(&self, raw: UnverifiedTx) -> Result<VerifiedTx, SwalError> {
        self.verify_tx_with_pq(raw, &Fips204MlDsa65Verifier)
    }

    /// Verifies an `UnverifiedTx` using an injected `PqVerifier`.
    pub fn verify_tx_with_pq(
        &self,
        raw: UnverifiedTx,
        pq_verifier: &dyn PqVerifier,
    ) -> Result<VerifiedTx, SwalError> {
        let pq_pubkey = self
            .accounts
            .get(&raw.sender)
            .and_then(|acc| acc.ml_dsa_65_pubkey.as_deref());
        raw.verify_with_pq(self.chain_id, pq_pubkey, pq_verifier)
    }

    /// Computes a deterministic SHA-256 commitment over the entire ledger state.
    #[must_use]
    pub fn compute_state_root(&self) -> Hash32 {
        let mut h = Sha256::new();
        h.update(b"SWAL_STATE_V6");
        h.update(self.chain_id.get().to_le_bytes());
        h.update([self.authorities.threshold]);
        for m in &self.authorities.members {
            h.update(m.as_bytes());
        }
        let mut pause_buf = Vec::new();
        self.pause_flags.encode_canonical(&mut pause_buf);
        h.update(&pause_buf);
        h.update(self.epoch_length.to_le_bytes());
        h.update(self.max_karma_per_epoch.get().to_le_bytes());
        h.update(self.circulating_swal.get().to_le_bytes());
        h.update(self.total_burned.get().to_le_bytes());
        h.update(self.amm.reserve_swal.get().to_le_bytes());
        h.update(self.amm.reserve_usdc.get().to_le_bytes());
        h.update(self.amm.max_price_impact_bps.get().to_le_bytes());
        h.update([u8::from(self.amm.bridge_online)]);

        let acc_len = u64::try_from(self.accounts.len()).unwrap_or(u64::MAX);
        h.update(acc_len.to_le_bytes());
        for (id, acc) in &self.accounts {
            h.update(id.as_bytes());
            h.update(acc.nonce.get().to_le_bytes());
            h.update(acc.swal_balance.get().to_le_bytes());
            h.update(acc.usdc_balance.get().to_le_bytes());
            h.update(acc.karma.get().to_le_bytes());
            h.update([u8::from(acc.is_verified_operator)]);
            h.update([u8::from(acc.is_delegated_agent)]);
            match &acc.ml_dsa_65_pubkey {
                None => h.update([0u8]),
                Some(pk) => {
                    h.update([1u8]);
                    let len = u32::try_from(pk.len()).unwrap_or(u32::MAX);
                    h.update(len.to_le_bytes());
                    h.update(pk);
                }
            }
            match acc.slashed_at_height {
                None => h.update([0u8]),
                Some(sh) => {
                    h.update([1u8]);
                    h.update(sh.get().to_le_bytes());
                }
            }
            let rev_len = u64::try_from(acc.revoked_delegations.len()).unwrap_or(u64::MAX);
            h.update(rev_len.to_le_bytes());
            for rev in &acc.revoked_delegations {
                h.update(rev.as_bytes());
            }
            let usage_len = u64::try_from(acc.delegation_usage.len()).unwrap_or(u64::MAX);
            h.update(usage_len.to_le_bytes());
            for (did, cnt) in &acc.delegation_usage {
                h.update(did.as_bytes());
                h.update(cnt.to_le_bytes());
            }
            h.update(acc.karma_epoch_index.to_le_bytes());
            h.update(acc.karma_earned_in_epoch.to_le_bytes());
            match &acc.vesting {
                None => h.update([0u8]),
                Some(v) => {
                    h.update([1u8]);
                    h.update(v.total.get().to_le_bytes());
                    h.update(v.cliff_height.get().to_le_bytes());
                    h.update(v.end_height.get().to_le_bytes());
                    let w_len = u64::try_from(v.withdrawals.len()).unwrap_or(u64::MAX);
                    h.update(w_len.to_le_bytes());
                    for w in &v.withdrawals {
                        h.update(w.height.get().to_le_bytes());
                        h.update(w.amount.get().to_le_bytes());
                    }
                }
            }
        }

        let att_len = u64::try_from(self.attestations.len()).unwrap_or(u64::MAX);
        h.update(att_len.to_le_bytes());
        for (batch_hash, rec) in &self.attestations {
            h.update(batch_hash.as_bytes());
            h.update(rec.submitter.as_bytes());
            let mut app_buf = Vec::new();
            rec.app.encode_canonical(&mut app_buf);
            h.update(&app_buf);
            h.update(rec.record_count.to_le_bytes());
            h.update(rec.event_timestamp.to_le_bytes());
            h.update(rec.block_height.get().to_le_bytes());
            h.update(rec.fee_burned.get().to_le_bytes());
        }

        let bridge_len = u64::try_from(self.pending_bridge_settlements.len()).unwrap_or(u64::MAX);
        h.update(bridge_len.to_le_bytes());
        for (sid, s) in &self.pending_bridge_settlements {
            h.update(sid.to_le_bytes());
            h.update(s.account.as_bytes());
            h.update(s.amount.get().to_le_bytes());
            h.update(s.destination_l2.as_bytes());
            h.update(s.queued_at_height.get().to_le_bytes());
        }

        let hp_len = u64::try_from(self.honeypot_accounts.len()).unwrap_or(u64::MAX);
        h.update(hp_len.to_le_bytes());
        for hp in &self.honeypot_accounts {
            h.update(hp.as_bytes());
        }

        let alert_len = u64::try_from(self.security_alerts.len()).unwrap_or(u64::MAX);
        h.update(alert_len.to_le_bytes());
        for (aid, alert) in &self.security_alerts {
            h.update(aid.to_le_bytes());
            h.update(alert.height.get().to_le_bytes());
            h.update(alert.actor.as_bytes());
            h.update(alert.honeypot.as_bytes());
            h.update(alert.action.as_bytes());
            h.update([u8::from(alert.auto_slashed)]);
        }

        h.update(self.incentive_pool.balance.get().to_le_bytes());
        h.update(self.incentive_pool.max_per_epoch.get().to_le_bytes());
        h.update(self.incentive_pool.current_epoch_index.to_le_bytes());
        h.update(self.incentive_pool.released_in_epoch.get().to_le_bytes());

        let ds_len = u64::try_from(self.datasets.len()).unwrap_or(u64::MAX);
        h.update(ds_len.to_le_bytes());
        for (did, listing) in &self.datasets {
            h.update(did.as_bytes());
            h.update(listing.creator.as_bytes());
            h.update(listing.content_hash.as_bytes());
            h.update(listing.price_swal.get().to_le_bytes());
            let rk_bytes = listing.resource_kind.as_bytes();
            let rk_len = u32::try_from(rk_bytes.len()).unwrap_or(u32::MAX);
            h.update(rk_len.to_le_bytes());
            h.update(rk_bytes);
            h.update(listing.listed_at_height.get().to_le_bytes());
        }

        let rcpt_ds_len = u64::try_from(self.access_receipts.len()).unwrap_or(u64::MAX);
        h.update(rcpt_ds_len.to_le_bytes());
        for (did, buyers) in &self.access_receipts {
            h.update(did.as_bytes());
            let b_len = u64::try_from(buyers.len()).unwrap_or(u64::MAX);
            h.update(b_len.to_le_bytes());
            for (buyer, rec) in buyers {
                h.update(buyer.as_bytes());
                h.update(rec.purchased_at_height.get().to_le_bytes());
                h.update(rec.price_paid_swal.get().to_le_bytes());
                h.update(rec.content_hash.as_bytes());
            }
        }

        let gov_len = u64::try_from(self.consumed_governance_actions.len()).unwrap_or(u64::MAX);
        h.update(gov_len.to_le_bytes());
        for (digest, expires_at) in &self.consumed_governance_actions {
            h.update(digest.as_bytes());
            h.update(expires_at.get().to_le_bytes());
        }

        let wp_len = u64::try_from(self.consumed_work_proofs.len()).unwrap_or(u64::MAX);
        h.update(wp_len.to_le_bytes());
        for wp in &self.consumed_work_proofs {
            h.update(wp.as_bytes());
        }

        Hash32(h.finalize().into())
    }

    /// Prunes consumed governance action digests strictly past their expiration height
    /// (`current_height > expires_at_height`). Expired actions can never be replayed
    /// because the expiry check rejects any action with `block_height > expires_at_height`.
    pub fn prune_expired_governance_actions(&mut self, current_height: BlockHeight) {
        self.consumed_governance_actions
            .retain(|_, &mut expires_at| current_height <= expires_at);
    }

    /// Verifies expiry, replay protection, and M-of-N multisig approvals for a governance action,
    /// then prunes already-expired entries and records the consumed action digest.
    fn verify_and_consume_governance_action(
        &mut self,
        action_tag: &[u8],
        governance_nonce: u64,
        expires_at_height: BlockHeight,
        fields: &[&[u8]],
        approvals: &[GovernanceApproval],
        block_height: BlockHeight,
    ) -> Result<(), SwalError> {
        if block_height > expires_at_height {
            return Err(SwalError::GovernanceActionExpired {
                expires_at: expires_at_height.get(),
                current: block_height.get(),
            });
        }
        let msg = governance_action_message(
            self.chain_id,
            action_tag,
            governance_nonce,
            expires_at_height,
            fields,
        );
        let action_digest = sha256_domain(b"SWAL_GOV_CONSUMED_V1", &[&msg]);
        if self
            .consumed_governance_actions
            .contains_key(&action_digest)
        {
            return Err(SwalError::GovernanceActionAlreadyExecuted {
                digest: action_digest,
            });
        }
        self.authorities.verify_multisig(&msg, approvals)?;
        self.prune_expired_governance_actions(block_height);
        self.consumed_governance_actions
            .insert(action_digest, expires_at_height);
        Ok(())
    }

    /// Rust 2024 explicit lifetime capture (`use<'a>`) iterating over governance-verified operators.
    pub fn verified_operators<'a>(&'a self) -> impl Iterator<Item = &'a AccountId> + use<'a> {
        self.accounts
            .iter()
            .filter(|(_, acc)| acc.is_verified_operator)
            .map(|(id, _)| id)
    }

    /// Records a security alert and automatically slashes Karma to `0` if `actor` is a
    /// delegated/agent account that touched a honeypot trap.
    fn record_honeypot_trip(
        &mut self,
        height: BlockHeight,
        actor: AccountId,
        honeypot: AccountId,
        action: &str,
    ) -> Result<SwalError, SwalError> {
        let mut auto_slashed = false;
        if let Some(acc) = self.accounts.get_mut(&actor)
            && acc.is_delegated_agent
        {
            acc.karma = BasisPoints::ZERO;
            acc.is_verified_operator = false;
            acc.slashed_at_height = Some(height);
            auto_slashed = true;
        }
        let id = self.next_alert_id;
        self.next_alert_id = id.checked_add(1).ok_or(SwalError::ArithmeticOverflow)?;
        self.security_alerts.insert(
            id,
            SecurityAlert {
                id,
                height,
                actor,
                honeypot,
                action: action.to_string(),
                auto_slashed,
            },
        );
        Ok(SwalError::HoneypotTriggered {
            honeypot,
            actor,
            auto_slashed,
        })
    }

    /// Applies a single `VerifiedTx` atomically at `block_height` using the default FIPS 204 PQ verifier.
    pub fn apply_tx(
        &mut self,
        tx: &VerifiedTx,
        block_height: BlockHeight,
    ) -> Result<(), SwalError> {
        self.apply_tx_with_pq(tx, block_height, &Fips204MlDsa65Verifier)
    }

    /// Applies a single `VerifiedTx` atomically at `block_height` with an injected `PqVerifier`.
    /// Typestate enforces that unverified transactions cannot be passed here.
    pub fn apply_tx_with_pq(
        &mut self,
        tx: &VerifiedTx,
        block_height: BlockHeight,
        pq_verifier: &dyn PqVerifier,
    ) -> Result<(), SwalError> {
        let sender_id = tx.sender();

        // Active Honeypot Defense: reject immediately, emit SecurityAlert, and auto-slash
        // delegated/agent actors without mutating balances or executing the payload.
        match tx.payload() {
            TxPayload::TransferSwal { to, .. } => {
                if self.honeypot_accounts.contains(&sender_id) {
                    let err = self.record_honeypot_trip(
                        block_height,
                        sender_id,
                        sender_id,
                        "TransferSwal",
                    )?;
                    return Err(err);
                }
                if self.honeypot_accounts.contains(to) {
                    let err =
                        self.record_honeypot_trip(block_height, sender_id, *to, "TransferSwal")?;
                    return Err(err);
                }
            }
            TxPayload::AmmSwap { .. } if self.honeypot_accounts.contains(&sender_id) => {
                let err =
                    self.record_honeypot_trip(block_height, sender_id, sender_id, "AmmSwap")?;
                return Err(err);
            }
            TxPayload::CreditVerifiedWork { target, .. } => {
                if self.honeypot_accounts.contains(&sender_id) {
                    let err = self.record_honeypot_trip(
                        block_height,
                        sender_id,
                        sender_id,
                        "CreditVerifiedWork",
                    )?;
                    return Err(err);
                }
                if self.honeypot_accounts.contains(target) {
                    let err = self.record_honeypot_trip(
                        block_height,
                        sender_id,
                        *target,
                        "CreditVerifiedWork",
                    )?;
                    return Err(err);
                }
            }
            _ => {}
        }

        let mut next = self.clone();

        // Enforce strict monotonic per-account nonce (anti-replay).
        let sender_acc = next.accounts.entry(sender_id).or_default();
        if tx.nonce() != sender_acc.nonce {
            return Err(SwalError::InvalidNonce {
                expected: sender_acc.nonce.get(),
                got: tx.nonce().get(),
            });
        }
        sender_acc.nonce = sender_acc.nonce.next()?;

        match tx.payload() {
            TxPayload::TransferSwal { to, amount } => {
                if next.pause_flags.is_transfers_paused(block_height) {
                    return Err(SwalError::SubsystemPaused {
                        subsystem: "transfers",
                    });
                }
                if *amount == MicroSwal::ZERO {
                    return Err(SwalError::ZeroAmount);
                }
                let Some(sender_mut) = next.accounts.get_mut(&sender_id) else {
                    return Err(SwalError::Unauthorized);
                };
                sender_mut.debit_swal(*amount, block_height)?;

                let recipient = next.accounts.entry(*to).or_default();
                recipient.swal_balance = recipient.swal_balance.checked_add(*amount)?;
            }

            TxPayload::TransferUsdc { to, amount } => {
                if next.pause_flags.is_transfers_paused(block_height) {
                    return Err(SwalError::SubsystemPaused {
                        subsystem: "transfers",
                    });
                }
                if *amount == MicroUsdc::ZERO {
                    return Err(SwalError::ZeroAmount);
                }
                let Some(sender_mut) = next.accounts.get_mut(&sender_id) else {
                    return Err(SwalError::Unauthorized);
                };
                if *amount > sender_mut.usdc_balance {
                    return Err(SwalError::InsufficientBalance {
                        needed: amount.get(),
                        available: sender_mut.usdc_balance.get(),
                    });
                }
                sender_mut.usdc_balance = sender_mut.usdc_balance.checked_sub(*amount)?;

                let recipient = next.accounts.entry(*to).or_default();
                recipient.usdc_balance = recipient.usdc_balance.checked_add(*amount)?;
            }

            TxPayload::TransferKarma { .. } => {
                return Err(SwalError::KarmaNonTransferable);
            }

            TxPayload::RegisterHybridKey { ml_dsa_65_pubkey } => {
                if ml_dsa_65_pubkey.len() != ML_DSA_65_PUBLIC_KEY_LEN {
                    return Err(SwalError::InvalidPqPublicKey {
                        expected: ML_DSA_65_PUBLIC_KEY_LEN,
                        got: ml_dsa_65_pubkey.len(),
                    });
                }
                let Some(sender_mut) = next.accounts.get_mut(&sender_id) else {
                    return Err(SwalError::Unauthorized);
                };
                sender_mut.ml_dsa_65_pubkey = Some(ml_dsa_65_pubkey.clone());
            }

            TxPayload::AttestEvent {
                app,
                batch_hash,
                record_count,
                event_timestamp,
            } => {
                if next.pause_flags.is_attestations_paused(block_height) {
                    return Err(SwalError::SubsystemPaused {
                        subsystem: "attestations",
                    });
                }
                if next.attestations.contains_key(batch_hash) {
                    return Err(SwalError::DuplicateAttestation);
                }

                let Some(sender_mut) = next.accounts.get_mut(&sender_id) else {
                    return Err(SwalError::Unauthorized);
                };
                let fee_burned = if sender_mut.karma >= BasisPoints::ZERO_FEE_THRESHOLD {
                    MicroSwal::ZERO
                } else {
                    let fee = MicroSwal::new(ATTESTATION_FEE_SWAL);
                    sender_mut.debit_swal(fee, block_height)?;
                    next.total_burned = next.total_burned.checked_add(fee)?;
                    next.circulating_swal = next.circulating_swal.checked_sub(fee)?;
                    fee
                };

                next.attestations.insert(
                    *batch_hash,
                    AttestationRecord {
                        submitter: sender_id,
                        app: app.clone(),
                        batch_hash: *batch_hash,
                        record_count: *record_count,
                        event_timestamp: *event_timestamp,
                        block_height,
                        fee_burned,
                    },
                );
            }

            TxPayload::DelegatedAttestEvent {
                delegation,
                app,
                batch_hash,
                record_count,
                event_timestamp,
            } => {
                if next.pause_flags.is_attestations_paused(block_height) {
                    return Err(SwalError::SubsystemPaused {
                        subsystem: "attestations",
                    });
                }
                if sender_id != delegation.delegate {
                    return Err(SwalError::DelegationScopeViolation {
                        reason: "tx sender does not match delegation.delegate".into(),
                    });
                }
                if block_height >= delegation.expires_at_height {
                    return Err(SwalError::DelegationExpired {
                        expires_at: delegation.expires_at_height.get(),
                        current: block_height.get(),
                    });
                }
                if *app != delegation.allowed_app {
                    return Err(SwalError::DelegationScopeViolation {
                        reason: "delegation allowed_app does not match attestation app".into(),
                    });
                }
                if next.attestations.contains_key(batch_hash) {
                    return Err(SwalError::DuplicateAttestation);
                }

                let delegation_id = delegation.delegation_id(next.chain_id);
                let delegator_pq = next
                    .accounts
                    .get(&delegation.delegator)
                    .and_then(|a| a.ml_dsa_65_pubkey.as_deref());
                delegation.verify_signature(next.chain_id, delegator_pq, pq_verifier)?;

                // Mark delegate as delegated agent for active honeypot defense.
                if let Some(delegate_acc) = next.accounts.get_mut(&sender_id) {
                    delegate_acc.is_delegated_agent = true;
                }

                // Anti-TOCTOU: inspect live delegator state in `next` (same-block revocation or slash).
                let Some(delegator_acc) = next.accounts.get_mut(&delegation.delegator) else {
                    return Err(SwalError::DelegationRevoked {
                        reason: "delegator account not found".into(),
                    });
                };
                if delegator_acc.slashed_at_height.is_some() {
                    return Err(SwalError::DelegationRevoked {
                        reason: "delegator has been slashed".into(),
                    });
                }
                if delegator_acc.revoked_delegations.contains(&delegation_id) {
                    return Err(SwalError::DelegationRevoked {
                        reason: "delegation explicitly revoked by delegator".into(),
                    });
                }

                let used = delegator_acc
                    .delegation_usage
                    .get(&delegation_id)
                    .copied()
                    .unwrap_or(0);
                if used >= delegation.max_karma_txs {
                    return Err(SwalError::DelegationQuotaExhausted {
                        used,
                        max: delegation.max_karma_txs,
                    });
                }
                let next_used = used.checked_add(1).ok_or(SwalError::ArithmeticOverflow)?;
                delegator_acc
                    .delegation_usage
                    .insert(delegation_id, next_used);

                let fee_burned = if delegator_acc.karma >= BasisPoints::ZERO_FEE_THRESHOLD {
                    MicroSwal::ZERO
                } else {
                    let fee = MicroSwal::new(ATTESTATION_FEE_SWAL);
                    delegator_acc.debit_swal(fee, block_height)?;
                    next.total_burned = next.total_burned.checked_add(fee)?;
                    next.circulating_swal = next.circulating_swal.checked_sub(fee)?;
                    fee
                };

                next.attestations.insert(
                    *batch_hash,
                    AttestationRecord {
                        submitter: delegation.delegator,
                        app: app.clone(),
                        batch_hash: *batch_hash,
                        record_count: *record_count,
                        event_timestamp: *event_timestamp,
                        block_height,
                        fee_burned,
                    },
                );
            }

            TxPayload::RevokeDelegation { delegation_id } => {
                let Some(sender_mut) = next.accounts.get_mut(&sender_id) else {
                    return Err(SwalError::Unauthorized);
                };
                sender_mut.revoked_delegations.insert(*delegation_id);
            }

            TxPayload::RegisterOperator {
                operator,
                governance_nonce,
                expires_at_height,
                approvals,
            } => {
                next.verify_and_consume_governance_action(
                    b"REGISTER_OPERATOR",
                    *governance_nonce,
                    *expires_at_height,
                    &[operator.as_bytes()],
                    approvals,
                    block_height,
                )?;
                let op_acc = next.accounts.entry(*operator).or_default();
                op_acc.is_verified_operator = true;
            }

            TxPayload::RegisterHoneypot {
                honeypot,
                governance_nonce,
                expires_at_height,
                approvals,
            } => {
                next.verify_and_consume_governance_action(
                    b"REGISTER_HONEYPOT",
                    *governance_nonce,
                    *expires_at_height,
                    &[honeypot.as_bytes()],
                    approvals,
                    block_height,
                )?;
                next.honeypot_accounts.insert(*honeypot);
            }

            TxPayload::CreditVerifiedWork {
                target,
                karma_delta,
                base_reward_swal,
                work_proof_hash,
                governance_nonce,
                expires_at_height,
                approvals,
            } => {
                if karma_delta.get() == 0 && *base_reward_swal == MicroSwal::ZERO {
                    return Err(SwalError::ZeroAmount);
                }
                let delta_bytes = karma_delta.get().to_le_bytes();
                let reward_bytes = base_reward_swal.get().to_le_bytes();
                next.verify_and_consume_governance_action(
                    b"CREDIT_VERIFIED_WORK",
                    *governance_nonce,
                    *expires_at_height,
                    &[
                        target.as_bytes(),
                        &delta_bytes,
                        &reward_bytes,
                        work_proof_hash.as_bytes(),
                    ],
                    approvals,
                    block_height,
                )?;
                if next.consumed_work_proofs.contains(work_proof_hash) {
                    return Err(SwalError::WorkProofAlreadyConsumed {
                        work_proof_hash: *work_proof_hash,
                    });
                }

                let epoch_len = next.epoch_length;
                let cap = next.max_karma_per_epoch;
                let target_karma_after = {
                    let target_acc = next.accounts.entry(*target).or_default();
                    if karma_delta.get() > 0 {
                        target_acc.credit_karma_with_epoch_cap(
                            *karma_delta,
                            block_height,
                            epoch_len,
                            cap,
                        )?;
                    }
                    target_acc.karma
                };

                if *base_reward_swal > MicroSwal::ZERO {
                    let weighted_reward = IncentivePool::compute_karma_weighted_reward(
                        *base_reward_swal,
                        target_karma_after,
                    )?;
                    if weighted_reward > MicroSwal::ZERO {
                        let released = next.incentive_pool.release_for_verified_work(
                            weighted_reward,
                            block_height,
                            epoch_len,
                        )?;
                        let target_acc = next.accounts.entry(*target).or_default();
                        target_acc.swal_balance = target_acc.swal_balance.checked_add(released)?;
                    }
                }

                next.consumed_work_proofs.insert(*work_proof_hash);
            }

            TxPayload::WithdrawIncentivePool { .. } => {
                return Err(SwalError::IncentivePoolNonWithdrawable);
            }

            TxPayload::ListDataset {
                dataset_id,
                content_hash,
                price_swal,
                resource_kind,
            } => {
                if *price_swal == MicroSwal::ZERO {
                    return Err(SwalError::ZeroAmount);
                }
                validate_resource_kind(resource_kind)?;
                if next.datasets.contains_key(dataset_id) {
                    return Err(SwalError::DatasetAlreadyListed);
                }
                // The first creator keeps a content hash; it may list it again itself.
                if next.datasets.values().any(|listing| {
                    listing.content_hash == *content_hash && listing.creator != sender_id
                }) {
                    return Err(SwalError::DatasetContentAlreadyListed);
                }
                next.datasets.insert(
                    *dataset_id,
                    DatasetListing {
                        dataset_id: *dataset_id,
                        creator: sender_id,
                        content_hash: *content_hash,
                        price_swal: *price_swal,
                        resource_kind: resource_kind.clone(),
                        listed_at_height: block_height,
                    },
                );
            }

            TxPayload::BuyDatasetAccess { dataset_id } => {
                if next.pause_flags.is_transfers_paused(block_height) {
                    return Err(SwalError::SubsystemPaused {
                        subsystem: "transfers",
                    });
                }
                let Some(listing) = next.datasets.get(dataset_id).cloned() else {
                    return Err(SwalError::DatasetNotFound);
                };
                if listing.creator == sender_id {
                    return Err(SwalError::SelfPurchase);
                }
                if next
                    .access_receipts
                    .get(dataset_id)
                    .is_some_and(|buyers| buyers.contains_key(&sender_id))
                {
                    return Err(SwalError::AlreadyPurchased);
                }

                let split = compute_sale_split(listing.price_swal)?;
                let Some(buyer_acc) = next.accounts.get_mut(&sender_id) else {
                    return Err(SwalError::Unauthorized);
                };
                buyer_acc.debit_swal(listing.price_swal, block_height)?;

                let creator_acc = next.accounts.entry(listing.creator).or_default();
                creator_acc.swal_balance =
                    creator_acc.swal_balance.checked_add(split.creator_amount)?;

                next.total_burned = next.total_burned.checked_add(split.burned_amount)?;
                next.circulating_swal = next.circulating_swal.checked_sub(split.burned_amount)?;
                next.incentive_pool
                    .replenish_from_marketplace(split.pool_amount)?;

                next.access_receipts.entry(*dataset_id).or_default().insert(
                    sender_id,
                    AccessReceipt {
                        dataset_id: *dataset_id,
                        buyer: sender_id,
                        purchased_at_height: block_height,
                        price_paid_swal: listing.price_swal,
                        content_hash: listing.content_hash,
                    },
                );
            }

            TxPayload::SlashKarma {
                target,
                fraud_proof_hash,
                governance_nonce,
                expires_at_height,
                approvals,
            } => {
                next.verify_and_consume_governance_action(
                    b"SLASH_KARMA",
                    *governance_nonce,
                    *expires_at_height,
                    &[target.as_bytes(), fraud_proof_hash.as_bytes()],
                    approvals,
                    block_height,
                )?;
                let target_acc = next.accounts.entry(*target).or_default();
                target_acc.karma = BasisPoints::ZERO;
                target_acc.is_verified_operator = false;
                // Anti-TOCTOU: atomically invalidates all active delegations from `target`.
                target_acc.slashed_at_height = Some(block_height);
            }

            TxPayload::RotateAuthorities {
                new_members,
                new_threshold,
                governance_nonce,
                expires_at_height,
                approvals,
            } => {
                let mut payload_bytes = Vec::new();
                for m in new_members {
                    payload_bytes.extend_from_slice(m.as_bytes());
                }
                payload_bytes.push(*new_threshold);
                next.verify_and_consume_governance_action(
                    b"ROTATE_AUTHORITIES",
                    *governance_nonce,
                    *expires_at_height,
                    &[&payload_bytes],
                    approvals,
                    block_height,
                )?;
                next.authorities = AuthoritySet::new(new_members.clone(), *new_threshold)?;
            }

            TxPayload::SetPauseFlags {
                flags,
                governance_nonce,
                expires_at_height,
                approvals,
            } => {
                if (flags.pause_amm || flags.pause_attestations || flags.pause_transfers)
                    && flags.auto_resume_height.is_none_or(|h| h <= block_height)
                {
                    return Err(SwalError::Unauthorized);
                }
                let mut f_bytes = Vec::new();
                flags.encode_canonical(&mut f_bytes);
                next.verify_and_consume_governance_action(
                    b"SET_PAUSE_FLAGS",
                    *governance_nonce,
                    *expires_at_height,
                    &[&f_bytes],
                    approvals,
                    block_height,
                )?;
                next.pause_flags = *flags;
            }

            TxPayload::AmmSwap {
                direction,
                amount_in,
                min_amount_out,
            } => {
                if next.pause_flags.is_amm_paused(block_height) {
                    return Err(SwalError::SubsystemPaused { subsystem: "amm" });
                }
                match direction {
                    SwapDirection::SwalToUsdc => {
                        let swal_in = MicroSwal::new(*amount_in);
                        let Some(sender_mut) = next.accounts.get_mut(&sender_id) else {
                            return Err(SwalError::Unauthorized);
                        };
                        sender_mut.debit_swal(swal_in, block_height)?;

                        let outcome = next.amm.swap_swal_for_usdc(
                            *amount_in,
                            *min_amount_out,
                            block_height,
                        )?;

                        let Some(sender_mut) = next.accounts.get_mut(&sender_id) else {
                            return Err(SwalError::Unauthorized);
                        };
                        sender_mut.usdc_balance = sender_mut
                            .usdc_balance
                            .checked_add(MicroUsdc::new(outcome.amount_out))?;
                        next.total_burned = next.total_burned.checked_add(outcome.fee_burn_swal)?;
                        next.circulating_swal =
                            next.circulating_swal.checked_sub(outcome.fee_burn_swal)?;
                    }
                    SwapDirection::UsdcToSwal => {
                        let usdc_in = MicroUsdc::new(*amount_in);
                        let Some(sender_mut) = next.accounts.get_mut(&sender_id) else {
                            return Err(SwalError::Unauthorized);
                        };
                        if usdc_in > sender_mut.usdc_balance {
                            return Err(SwalError::InsufficientBalance {
                                needed: usdc_in.get(),
                                available: sender_mut.usdc_balance.get(),
                            });
                        }
                        sender_mut.usdc_balance = sender_mut.usdc_balance.checked_sub(usdc_in)?;

                        let outcome = next.amm.swap_usdc_for_swal(
                            *amount_in,
                            *min_amount_out,
                            block_height,
                        )?;

                        let Some(sender_mut) = next.accounts.get_mut(&sender_id) else {
                            return Err(SwalError::Unauthorized);
                        };
                        sender_mut.swal_balance = sender_mut
                            .swal_balance
                            .checked_add(MicroSwal::new(outcome.amount_out))?;
                        next.total_burned = next.total_burned.checked_add(outcome.fee_burn_swal)?;
                        next.circulating_swal =
                            next.circulating_swal.checked_sub(outcome.fee_burn_swal)?;
                    }
                }
            }

            TxPayload::RequestBridgeWithdraw {
                amount,
                destination_l2,
            } => {
                if next.pause_flags.is_transfers_paused(block_height) {
                    return Err(SwalError::SubsystemPaused {
                        subsystem: "transfers",
                    });
                }
                if *amount == MicroUsdc::ZERO {
                    return Err(SwalError::ZeroAmount);
                }
                let Some(sender_mut) = next.accounts.get_mut(&sender_id) else {
                    return Err(SwalError::Unauthorized);
                };
                if *amount > sender_mut.usdc_balance {
                    return Err(SwalError::InsufficientBalance {
                        needed: amount.get(),
                        available: sender_mut.usdc_balance.get(),
                    });
                }
                sender_mut.usdc_balance = sender_mut.usdc_balance.checked_sub(*amount)?;

                if !next.amm.bridge_online {
                    let id = next.next_settlement_id;
                    next.next_settlement_id =
                        id.checked_add(1).ok_or(SwalError::ArithmeticOverflow)?;
                    next.pending_bridge_settlements.insert(
                        id,
                        PendingBridgeSettlement {
                            id,
                            account: sender_id,
                            amount: *amount,
                            destination_l2: destination_l2.clone(),
                            queued_at_height: block_height,
                        },
                    );
                }
            }
        }

        *self = next;
        Ok(())
    }
}

/// Deterministic App-Chain & Attestation Ledger for SWAL Network v0.5.0.
#[derive(Debug, Clone)]
pub struct SwalChain {
    genesis_state: SwalState,
    pub state: SwalState,
    pub blocks: Vec<SealedBlock>,
}

impl SwalChain {
    pub fn new_genesis(
        chain_id: ChainId,
        authorities: AuthoritySet,
        genesis_proposer_key: &SigningKey,
        genesis_timestamp: u64,
        initial_accounts: Vec<GenesisAccount>,
        initial_amm: AmmPool,
    ) -> Result<Self, SwalError> {
        Self::new_genesis_with_incentive_pool(
            chain_id,
            authorities,
            genesis_proposer_key,
            genesis_timestamp,
            initial_accounts,
            initial_amm,
            MicroSwal::ZERO,
            MicroSwal::new(DEFAULT_MAX_INCENTIVE_PER_EPOCH),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_genesis_with_incentive_pool(
        chain_id: ChainId,
        authorities: AuthoritySet,
        genesis_proposer_key: &SigningKey,
        genesis_timestamp: u64,
        initial_accounts: Vec<GenesisAccount>,
        initial_amm: AmmPool,
        incentive_pool_swal: MicroSwal,
        max_incentive_per_epoch: MicroSwal,
    ) -> Result<Self, SwalError> {
        let genesis_proposer = AccountId(genesis_proposer_key.verifying_key().to_bytes());
        if !authorities.contains(&genesis_proposer) {
            return Err(SwalError::Unauthorized);
        }

        let mut accounts = BTreeMap::new();
        let mut allocated_swal = initial_amm.reserve_swal.checked_add(incentive_pool_swal)?;
        if allocated_swal.get() > SUPPLY_CAP {
            return Err(SwalError::SupplyCapExceeded {
                allocated: allocated_swal.get(),
                cap: SUPPLY_CAP,
            });
        }

        for entry in initial_accounts {
            if let Some(ref vesting) = entry.vesting {
                vesting.validate()?;
                if vesting.total > entry.swal_balance {
                    return Err(SwalError::InsufficientBalance {
                        needed: vesting.total.get(),
                        available: entry.swal_balance.get(),
                    });
                }
            }
            allocated_swal = allocated_swal.checked_add(entry.swal_balance)?;
            if allocated_swal.get() > SUPPLY_CAP {
                return Err(SwalError::SupplyCapExceeded {
                    allocated: allocated_swal.get(),
                    cap: SUPPLY_CAP,
                });
            }

            accounts.insert(
                entry.account_id,
                AccountState {
                    nonce: Nonce::ZERO,
                    swal_balance: entry.swal_balance,
                    usdc_balance: entry.usdc_balance,
                    karma: entry.karma,
                    is_verified_operator: entry.is_verified_operator,
                    is_delegated_agent: false,
                    ml_dsa_65_pubkey: None,
                    slashed_at_height: None,
                    revoked_delegations: BTreeSet::new(),
                    delegation_usage: BTreeMap::new(),
                    karma_epoch_index: 0,
                    karma_earned_in_epoch: 0,
                    vesting: entry.vesting,
                },
            );
        }

        let max_karma_per_epoch = BasisPoints::new(DEFAULT_MAX_KARMA_PER_EPOCH)?;
        let genesis_state = SwalState {
            chain_id,
            authorities,
            pause_flags: PauseFlags::default(),
            epoch_length: DEFAULT_EPOCH_BLOCKS,
            max_karma_per_epoch,
            circulating_swal: allocated_swal,
            total_burned: MicroSwal::ZERO,
            accounts,
            attestations: BTreeMap::new(),
            amm: initial_amm,
            pending_bridge_settlements: BTreeMap::new(),
            next_settlement_id: 0,
            honeypot_accounts: BTreeSet::new(),
            security_alerts: BTreeMap::new(),
            next_alert_id: 0,
            incentive_pool: IncentivePool::new(incentive_pool_swal, max_incentive_per_epoch),
            datasets: BTreeMap::new(),
            access_receipts: BTreeMap::new(),
            consumed_governance_actions: BTreeMap::new(),
            consumed_work_proofs: BTreeSet::new(),
        };

        let state_root = genesis_state.compute_state_root();
        let tx_merkle_root = compute_merkle_root(chain_id, &[]);
        let preimage = block_header_signing_bytes(
            chain_id,
            BlockHeight::ZERO,
            Hash32::ZERO,
            state_root,
            tx_merkle_root,
            genesis_timestamp,
            genesis_proposer,
        );
        let proposer_signature = SignatureSuite::sign_ed25519(genesis_proposer_key, &preimage);
        let header = BlockHeader {
            height: BlockHeight::ZERO,
            prev_hash: Hash32::ZERO,
            state_root,
            tx_merkle_root,
            timestamp: genesis_timestamp,
            proposer: genesis_proposer,
            proposer_signature,
        };
        let hash = header.hash();
        let genesis_block = SealedBlock {
            header,
            transactions: Vec::new(),
            hash,
        };

        Ok(Self {
            genesis_state: genesis_state.clone(),
            state: genesis_state,
            blocks: vec![genesis_block],
        })
    }

    #[must_use]
    pub fn genesis_state(&self) -> &SwalState {
        &self.genesis_state
    }

    #[must_use]
    pub fn height(&self) -> BlockHeight {
        self.blocks
            .last()
            .map_or(BlockHeight::ZERO, |b| b.header.height)
    }

    #[must_use]
    pub fn account(&self, id: &AccountId) -> AccountState {
        self.state.accounts.get(id).cloned().unwrap_or_default()
    }

    #[must_use]
    pub fn access_receipt(&self, dataset_id: &Hash32, buyer: &AccountId) -> Option<&AccessReceipt> {
        self.state
            .access_receipts
            .get(dataset_id)
            .and_then(|buyers| buyers.get(buyer))
    }

    /// Reconstructs a `SwalChain` from a verified snapshot state and valid block history.
    pub fn from_recovered(
        genesis_state: SwalState,
        state: SwalState,
        blocks: Vec<SealedBlock>,
    ) -> Result<Self, SwalError> {
        let chain = Self {
            genesis_state,
            state,
            blocks,
        };
        chain.verify_chain()?;
        Ok(chain)
    }

    /// Assembles a `DraftBlock` by verifying (classical + hybrid PQ) and applying every transaction.
    pub fn draft_block(
        &self,
        timestamp: u64,
        raw_txs: Vec<UnverifiedTx>,
    ) -> Result<DraftBlock, SwalError> {
        let Some(prev) = self.blocks.last() else {
            return Err(SwalError::ChainCorruption {
                height: 0,
                reason: "empty chain".into(),
            });
        };
        if timestamp < prev.header.timestamp {
            return Err(SwalError::NonMonotonicTimestamp {
                prev: prev.header.timestamp,
                got: timestamp,
            });
        }
        let next_height = prev.header.height.next()?;
        let chain_id = self.state.chain_id;

        let mut candidate_state = self.state.clone();
        let mut verified_raw = Vec::with_capacity(raw_txs.len());
        for raw in raw_txs {
            let verified = candidate_state.verify_tx(raw)?;
            candidate_state.apply_tx(&verified, next_height)?;
            verified_raw.push(verified.into_unverified());
        }

        let tx_merkle_root = compute_merkle_root(chain_id, &verified_raw);
        let state_root = candidate_state.compute_state_root();

        Ok(DraftBlock {
            chain_id,
            height: next_height,
            prev_hash: prev.hash,
            timestamp,
            transactions: verified_raw,
            tx_merkle_root,
            state_root,
            candidate_state,
        })
    }

    /// Assembles a `DraftBlock` from already-verified transactions (avoiding duplicate
    /// signature verification when the caller has already run `SwalState::verify_tx`).
    pub fn draft_block_verified(
        &self,
        timestamp: u64,
        verified_txs: Vec<VerifiedTx>,
    ) -> Result<DraftBlock, SwalError> {
        let Some(prev) = self.blocks.last() else {
            return Err(SwalError::ChainCorruption {
                height: 0,
                reason: "empty chain".into(),
            });
        };
        if timestamp < prev.header.timestamp {
            return Err(SwalError::NonMonotonicTimestamp {
                prev: prev.header.timestamp,
                got: timestamp,
            });
        }
        let next_height = prev.header.height.next()?;
        let chain_id = self.state.chain_id;

        let mut candidate_state = self.state.clone();
        let mut verified_raw = Vec::with_capacity(verified_txs.len());
        for verified in verified_txs {
            candidate_state.apply_tx(&verified, next_height)?;
            verified_raw.push(verified.into_unverified());
        }

        let tx_merkle_root = compute_merkle_root(chain_id, &verified_raw);
        let state_root = candidate_state.compute_state_root();

        Ok(DraftBlock {
            chain_id,
            height: next_height,
            prev_hash: prev.hash,
            timestamp,
            transactions: verified_raw,
            tx_merkle_root,
            state_root,
            candidate_state,
        })
    }

    /// Commits a previously sealed block and its resulting `SwalState` in memory.
    pub fn commit_sealed(&mut self, sealed: SealedBlock, new_state: SwalState) {
        self.state = new_state;
        self.blocks.push(sealed);
    }

    /// Convenience method: builds a `DraftBlock`, seals it with `proposer_key`, and commits.
    pub fn produce_block(
        &mut self,
        proposer_key: &SigningKey,
        timestamp: u64,
        raw_txs: Vec<UnverifiedTx>,
    ) -> Result<&SealedBlock, SwalError> {
        let draft = self.draft_block(timestamp, raw_txs)?;
        let (sealed, new_state) = draft.seal(proposer_key)?;
        self.commit_sealed(sealed, new_state);
        self.blocks.last().ok_or(SwalError::ChainCorruption {
            height: 0,
            reason: "failed to append block".into(),
        })
    }

    /// Full deterministic replay and cryptographic verification of the entire chain,
    /// including mandatory proposer block signatures and hybrid PQ signatures.
    pub fn verify_chain(&self) -> Result<(), SwalError> {
        let Some(genesis) = self.blocks.first() else {
            return Err(SwalError::ChainCorruption {
                height: 0,
                reason: "empty chain".into(),
            });
        };

        let chain_id = self.genesis_state.chain_id;
        if genesis.header.height != BlockHeight::ZERO || genesis.header.prev_hash != Hash32::ZERO {
            return Err(SwalError::ChainCorruption {
                height: 0,
                reason: "invalid genesis header".into(),
            });
        }
        if !genesis.transactions.is_empty() {
            return Err(SwalError::ChainCorruption {
                height: 0,
                reason: "genesis block must not contain transactions".into(),
            });
        }
        genesis.verify_seal(chain_id, &self.genesis_state.authorities)?;
        if genesis.header.state_root != self.genesis_state.compute_state_root() {
            return Err(SwalError::ChainCorruption {
                height: 0,
                reason: "genesis state root mismatch".into(),
            });
        }

        let mut replay_state = self.genesis_state.clone();
        for window in self.blocks.windows(2) {
            let [prev, curr] = window else {
                continue;
            };
            let expected_height = prev.header.height.next()?;
            if curr.header.height != expected_height {
                return Err(SwalError::ChainCorruption {
                    height: curr.header.height.get(),
                    reason: format!("non-sequential height: expected {}", expected_height.get()),
                });
            }
            if curr.header.prev_hash != prev.hash {
                return Err(SwalError::ChainCorruption {
                    height: curr.header.height.get(),
                    reason: "prev_hash link broken".into(),
                });
            }
            if curr.header.timestamp < prev.header.timestamp {
                return Err(SwalError::ChainCorruption {
                    height: curr.header.height.get(),
                    reason: "timestamp regressed".into(),
                });
            }

            for raw_tx in &curr.transactions {
                let verified = replay_state.verify_tx(raw_tx.clone()).map_err(|e| {
                    SwalError::ChainCorruption {
                        height: curr.header.height.get(),
                        reason: format!("tx signature failed during replay: {e}"),
                    }
                })?;
                replay_state
                    .apply_tx(&verified, curr.header.height)
                    .map_err(|e| SwalError::ChainCorruption {
                        height: curr.header.height.get(),
                        reason: format!("tx execution failed during replay: {e}"),
                    })?;
            }

            curr.verify_seal(chain_id, &replay_state.authorities)?;

            if curr.header.state_root != replay_state.compute_state_root() {
                return Err(SwalError::ChainCorruption {
                    height: curr.header.height.get(),
                    reason: "state_root mismatch".into(),
                });
            }
        }

        if replay_state.compute_state_root() != self.state.compute_state_root() {
            return Err(SwalError::ChainCorruption {
                height: self.height().get(),
                reason: "head state diverges from replayed chain state".into(),
            });
        }

        Ok(())
    }

    /// O(1) verification of head block integrity, linkage, cryptographic seal,
    /// and head state consistency against a precomputed `state_root`.
    ///
    /// Intended for latency-sensitive readiness probes (`/readyz`). Full-chain
    /// replay from genesis remains in [`Self::verify_chain`] for startup recovery
    /// and audit checks.
    pub fn verify_head(&self, state_root: Hash32) -> Result<(), SwalError> {
        let head = match self.blocks.as_slice() {
            [] => {
                return Err(SwalError::ChainCorruption {
                    height: 0,
                    reason: "empty chain".into(),
                });
            }
            [genesis] => {
                if genesis.header.height != BlockHeight::ZERO
                    || genesis.header.prev_hash != Hash32::ZERO
                {
                    return Err(SwalError::ChainCorruption {
                        height: 0,
                        reason: "invalid genesis header".into(),
                    });
                }
                if !genesis.transactions.is_empty() {
                    return Err(SwalError::ChainCorruption {
                        height: 0,
                        reason: "genesis block must not contain transactions".into(),
                    });
                }
                genesis
            }
            [.., prev, head] => {
                let expected_height = prev.header.height.next()?;
                if head.header.height != expected_height {
                    return Err(SwalError::ChainCorruption {
                        height: head.header.height.get(),
                        reason: format!(
                            "non-sequential height: expected {}",
                            expected_height.get()
                        ),
                    });
                }
                if head.header.prev_hash != prev.hash {
                    return Err(SwalError::ChainCorruption {
                        height: head.header.height.get(),
                        reason: "prev_hash link broken".into(),
                    });
                }
                if head.header.timestamp < prev.header.timestamp {
                    return Err(SwalError::ChainCorruption {
                        height: head.header.height.get(),
                        reason: "timestamp regressed".into(),
                    });
                }
                head
            }
        };

        head.verify_seal(self.state.chain_id, &self.state.authorities)?;

        if head.header.state_root != state_root {
            return Err(SwalError::ChainCorruption {
                height: head.header.height.get(),
                reason: "head state root mismatch".into(),
            });
        }

        Ok(())
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects
)]
mod tests {
    use ed25519_dalek::SigningKey;

    use super::*;
    use crate::crypto::sha256_domain;
    use crate::types::SWAL_UNIT;

    const TEST_CHAIN_ID: ChainId = ChainId::new(202604);

    fn make_chain() -> (SwalChain, SigningKey, SigningKey) {
        let auth1 = SigningKey::from_bytes(&[1u8; 32]);
        let auth2 = SigningKey::from_bytes(&[2u8; 32]);
        let operator = SigningKey::from_bytes(&[10u8; 32]);

        let authorities = AuthoritySet::new(
            vec![
                AccountId(auth1.verifying_key().to_bytes()),
                AccountId(auth2.verifying_key().to_bytes()),
            ],
            2,
        )
        .unwrap();
        let amm = AmmPool::new(
            MicroSwal::new(10_000_000 * SWAL_UNIT),
            MicroUsdc::new(2_000_000 * SWAL_UNIT),
        )
        .unwrap();

        let chain = SwalChain::new_genesis(
            TEST_CHAIN_ID,
            authorities,
            &auth1,
            1_700_000_000,
            vec![GenesisAccount {
                account_id: AccountId(operator.verifying_key().to_bytes()),
                swal_balance: MicroSwal::new(10_000 * SWAL_UNIT),
                usdc_balance: MicroUsdc::new(5_000 * SWAL_UNIT),
                karma: BasisPoints::ZERO_FEE_THRESHOLD,
                is_verified_operator: true,
                vesting: None,
            }],
            amm,
        )
        .unwrap();
        (chain, auth1, operator)
    }

    fn attest_tx(operator: &SigningKey, nonce: u64, tag: &[u8]) -> UnverifiedTx {
        UnverifiedTx::sign_ed25519(
            TEST_CHAIN_ID,
            operator,
            Nonce::new(nonce),
            TxPayload::AttestEvent {
                app: AppSource::Fize,
                batch_hash: sha256_domain(b"VERIFY_HEAD_TEST", &[tag]),
                record_count: 1,
                event_timestamp: 1_700_000_000 + nonce,
            },
        )
    }

    #[test]
    fn verify_head_accepts_valid_genesis_and_multi_block_chain() {
        let (mut chain, auth1, operator) = make_chain();
        let genesis_root = chain.state.compute_state_root();
        assert!(chain.verify_head(genesis_root).is_ok());

        let tx0 = attest_tx(&operator, 0, b"b1");
        chain
            .produce_block(&auth1, 1_700_000_001, vec![tx0])
            .unwrap();
        let root1 = chain.state.compute_state_root();
        assert!(chain.verify_head(root1).is_ok());

        let tx1 = attest_tx(&operator, 1, b"b2");
        chain
            .produce_block(&auth1, 1_700_000_002, vec![tx1])
            .unwrap();
        let root2 = chain.state.compute_state_root();
        assert!(chain.verify_head(root2).is_ok());
    }

    #[test]
    fn verify_head_rejects_empty_chain() {
        let (mut chain, _auth1, _operator) = make_chain();
        let root = chain.state.compute_state_root();
        chain.blocks.clear();

        let err = chain.verify_head(root).unwrap_err();
        assert!(matches!(
            err,
            SwalError::ChainCorruption { height: 0, ref reason } if reason == "empty chain"
        ));
    }

    #[test]
    fn verify_head_rejects_invalid_genesis_invariants() {
        let (base_chain, _auth1, operator) = make_chain();
        let root = base_chain.state.compute_state_root();

        // Non-zero prev_hash at genesis.
        let mut bad_prev = base_chain.clone();
        bad_prev.blocks[0].header.prev_hash = sha256_domain(b"BAD_PREV", &[b"1"]);
        assert!(matches!(
            bad_prev.verify_head(root),
            Err(SwalError::ChainCorruption { height: 0, ref reason }) if reason == "invalid genesis header"
        ));

        // Non-zero height at genesis.
        let mut bad_height = base_chain.clone();
        bad_height.blocks[0].header.height = BlockHeight::new(1);
        assert!(matches!(
            bad_height.verify_head(root),
            Err(SwalError::ChainCorruption { height: 0, ref reason }) if reason == "invalid genesis header"
        ));

        // Non-empty transactions at genesis.
        let mut bad_txs = base_chain;
        bad_txs.blocks[0]
            .transactions
            .push(attest_tx(&operator, 0, b"gen_tx"));
        assert!(matches!(
            bad_txs.verify_head(root),
            Err(SwalError::ChainCorruption { height: 0, ref reason }) if reason == "genesis block must not contain transactions"
        ));
    }

    #[test]
    fn verify_head_rejects_broken_links_non_sequential_height_and_timestamp_regression() {
        let (mut chain, auth1, operator) = make_chain();
        chain
            .produce_block(&auth1, 1_700_000_010, vec![attest_tx(&operator, 0, b"b1")])
            .unwrap();
        let root = chain.state.compute_state_root();

        // Broken prev_hash link.
        let mut broken_link = chain.clone();
        broken_link.blocks[1].header.prev_hash = Hash32::ZERO;
        assert!(matches!(
            broken_link.verify_head(root),
            Err(SwalError::ChainCorruption { height: 1, ref reason }) if reason == "prev_hash link broken"
        ));

        // Non-sequential height.
        let mut bad_height = chain.clone();
        bad_height.blocks[1].header.height = BlockHeight::new(5);
        assert!(matches!(
            bad_height.verify_head(root),
            Err(SwalError::ChainCorruption { height: 5, ref reason }) if reason.contains("non-sequential height")
        ));

        // Regressed timestamp.
        let mut bad_ts = chain;
        bad_ts.blocks[1].header.timestamp = 1_699_999_999;
        assert!(matches!(
            bad_ts.verify_head(root),
            Err(SwalError::ChainCorruption { height: 1, ref reason }) if reason == "timestamp regressed"
        ));
    }

    #[test]
    fn verify_head_rejects_invalid_head_seal() {
        let (mut chain, auth1, operator) = make_chain();
        chain
            .produce_block(&auth1, 1_700_000_010, vec![attest_tx(&operator, 0, b"b1")])
            .unwrap();
        let root = chain.state.compute_state_root();

        // Corrupted proposer signature.
        let mut bad_sig = chain.clone();
        bad_sig.blocks[1].header.proposer_signature = SignatureSuite::Ed25519Strict {
            signature: [0u8; 64],
        };
        assert!(matches!(
            bad_sig.verify_head(root),
            Err(SwalError::ChainCorruption { height: 1, ref reason }) if reason == "invalid proposer block signature"
        ));

        // Unauthorized proposer.
        let mut bad_proposer = chain.clone();
        bad_proposer.blocks[1].header.proposer = AccountId(operator.verifying_key().to_bytes());
        assert!(matches!(
            bad_proposer.verify_head(root),
            Err(SwalError::ChainCorruption { height: 1, ref reason }) if reason == "proposer is not in active authority set"
        ));

        // Tampered transaction list (tx_merkle_root mismatch).
        let mut bad_merkle = chain.clone();
        bad_merkle.blocks[1].transactions.clear();
        assert!(matches!(
            bad_merkle.verify_head(root),
            Err(SwalError::ChainCorruption { height: 1, ref reason }) if reason == "tx_merkle_root mismatch"
        ));

        // Mismatched block hash.
        let mut bad_hash = chain;
        bad_hash.blocks[1].hash = Hash32::ZERO;
        assert!(matches!(
            bad_hash.verify_head(root),
            Err(SwalError::ChainCorruption { height: 1, ref reason }) if reason == "block hash mismatch"
        ));
    }

    #[test]
    fn verify_head_rejects_state_root_mismatch() {
        let (mut chain, auth1, operator) = make_chain();
        chain
            .produce_block(&auth1, 1_700_000_010, vec![attest_tx(&operator, 0, b"b1")])
            .unwrap();

        let wrong_root = sha256_domain(b"WRONG_ROOT", &[b"mismatch"]);
        let err = chain.verify_head(wrong_root).unwrap_err();
        assert!(matches!(
            err,
            SwalError::ChainCorruption { height: 1, ref reason } if reason == "head state root mismatch"
        ));
    }
}

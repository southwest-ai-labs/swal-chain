//! Metal-level `swal-chain` signer & verifier for `SWAL Vault` (`crypto-pq`).
//!
//! Uses `swal-chain` (`default-features = false, features = ["wasm"]`) so the mobile/desktop
//! hardware vault shares the exact canonical types, domain separators, and FIPS 204 ML-DSA-65
//! hybrid signature envelope without pulling in `tokio`, `axum`, or `std::fs`.
//!
//! Security invariants:
//! - Master hardware keys (`Ed25519` + `ML-DSA-65`) never leave `SWAL Vault`.
//! - PWAs (`Fi'ze`, `Shelf`, `Gara-G`) receive only scoped, time-bounded `SessionDelegation`s
//!   valid strictly for `DelegatedAttestEvent`.
//! - Financial / marketplace transactions (`TransferSwal`, `AmmSwap`, `ListDataset`,
//!   `BuyDatasetAccess`) require explicit user confirmation (`user_confirmed == true`).

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use swal_chain::{
    ml_dsa_65_pubkey_from_seed, AccessReceipt, AccountId, AppSource, BlockHeight, ChainId,
    Fips204MlDsa65Verifier, Hash32, MicroSwal, MicroUsdc, Nonce, SessionDelegation, SwalError,
    SwalState, TxPayload, UnverifiedTx, ML_DSA_65_SEED_LEN,
};

/// Errors produced by `SWAL Vault` chain signing and local state/receipt verification.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum VaultSignerError {
    #[error(
        "explicit user confirmation in SWAL Vault is required before signing this transaction"
    )]
    ExplicitUserConfirmationRequired,
    #[error("session delegation expiry ({expires_at}) must be strictly greater than current height ({current})")]
    InvalidDelegationExpiry { expires_at: u64, current: u64 },
    #[error("session delegation expired at height {expires_at} (current height {current})")]
    DelegationExpired { expires_at: u64, current: u64 },
    #[error("session delegation max_karma_txs must be greater than zero")]
    ZeroDelegationQuota,
    #[error("transaction payload is prohibited by protocol rule: {reason}")]
    ProhibitedPayload { reason: &'static str },
    #[error("state_root mismatch: node reported {reported}, local state computed {expected}")]
    StateRootMismatch { expected: Hash32, reported: Hash32 },
    #[error("state summary field mismatch: {reason}")]
    StateSummaryMismatch { reason: String },
    #[error("access receipt verification failed: {reason}")]
    ReceiptMismatch { reason: String },
    #[error(transparent)]
    Chain(#[from] SwalError),
}

/// Mirror of `swal-node`'s `GET /v1/state/summary` JSON payload for local verification in the Vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeStateSummary {
    pub height: BlockHeight,
    pub state_root: Hash32,
    pub circulating_swal: MicroSwal,
    pub total_burned: MicroSwal,
    pub amm_reserve_swal: MicroSwal,
    pub amm_reserve_usdc: MicroUsdc,
    pub incentive_pool_swal: MicroSwal,
    pub dataset_count: usize,
    pub attestation_count: usize,
    pub pending_bridge_settlements: usize,
}

/// Derives the `AccountId` (Ed25519 public key) and ML-DSA-65 public key (1,952 bytes)
/// from the Vault's 32-byte Ed25519 and ML-DSA-65 seeds.
#[must_use]
pub fn derive_hybrid_identity(
    ed25519_seed: &[u8; 32],
    ml_dsa_seed: &[u8; ML_DSA_65_SEED_LEN],
) -> (AccountId, Vec<u8>) {
    let ed_sk = SigningKey::from_bytes(ed25519_seed);
    let account_id = AccountId(ed_sk.verifying_key().to_bytes());
    let pq_pubkey = ml_dsa_65_pubkey_from_seed(ml_dsa_seed);
    (account_id, pq_pubkey)
}

/// Issues a scoped, time-bounded `SessionDelegation` signed with the hybrid
/// `SignatureSuite::HybridEd25519MlDsa65` envelope for a Commercial Triad PWA
/// (`Fi'ze`, `Shelf`, or `Gara-G`).
#[allow(clippy::too_many_arguments)]
pub fn create_session_delegation(
    chain_id: ChainId,
    delegator_ed25519_seed: &[u8; 32],
    delegator_ml_dsa_seed: &[u8; ML_DSA_65_SEED_LEN],
    delegate: AccountId,
    allowed_app: AppSource,
    max_karma_txs: u32,
    current_height: BlockHeight,
    expires_at_height: BlockHeight,
    nonce: Nonce,
) -> Result<SessionDelegation, VaultSignerError> {
    if max_karma_txs == 0 {
        return Err(VaultSignerError::ZeroDelegationQuota);
    }
    if expires_at_height <= current_height {
        return Err(VaultSignerError::InvalidDelegationExpiry {
            expires_at: expires_at_height.get(),
            current: current_height.get(),
        });
    }

    let ed_sk = SigningKey::from_bytes(delegator_ed25519_seed);
    let delegation = SessionDelegation::sign_hybrid(
        chain_id,
        &ed_sk,
        delegator_ml_dsa_seed,
        delegate,
        allowed_app,
        max_karma_txs,
        expires_at_height,
        nonce,
    )?;
    Ok(delegation)
}

/// Verifies a `SessionDelegation` locally against both cryptographic hybrid signatures
/// (`Ed25519 + ML-DSA-65`) and block-height expiration.
pub fn verify_session_delegation(
    delegation: &SessionDelegation,
    chain_id: ChainId,
    delegator_pq_pubkey: Option<&[u8]>,
    current_height: BlockHeight,
) -> Result<(), VaultSignerError> {
    if current_height >= delegation.expires_at_height {
        return Err(VaultSignerError::DelegationExpired {
            expires_at: delegation.expires_at_height.get(),
            current: current_height.get(),
        });
    }
    delegation.verify_signature(chain_id, delegator_pq_pubkey, &Fips204MlDsa65Verifier)?;
    Ok(())
}

/// Signs a `swal-chain` transaction (`UnverifiedTx`) inside `SWAL Vault`.
///
/// High-value payloads (`TransferSwal`, `TransferUsdc`, `AmmSwap`, `ListDataset`,
/// `BuyDatasetAccess`, `RequestBridgeWithdraw`, `RegisterHybridKey`, `RevokeDelegation`)
/// MUST pass `user_confirmed = true` (explicit biometric/PIN approval in the Vault UI).
pub fn sign_chain_tx(
    chain_id: ChainId,
    ed25519_seed: &[u8; 32],
    ml_dsa_seed: Option<&[u8; ML_DSA_65_SEED_LEN]>,
    nonce: Nonce,
    payload: TxPayload,
    user_confirmed: bool,
) -> Result<UnverifiedTx, VaultSignerError> {
    match &payload {
        TxPayload::TransferKarma { .. } => {
            return Err(VaultSignerError::ProhibitedPayload {
                reason: "karma is soulbound and non-transferable",
            });
        }
        TxPayload::WithdrawIncentivePool { .. } => {
            return Err(VaultSignerError::ProhibitedPayload {
                reason: "incentive pool is protocol-locked and non-withdrawable",
            });
        }
        TxPayload::TransferSwal { .. }
        | TxPayload::TransferUsdc { .. }
        | TxPayload::AmmSwap { .. }
        | TxPayload::ListDataset { .. }
        | TxPayload::BuyDatasetAccess { .. }
        | TxPayload::RequestBridgeWithdraw { .. }
        | TxPayload::RegisterHybridKey { .. }
        | TxPayload::RevokeDelegation { .. }
            if !user_confirmed =>
        {
            return Err(VaultSignerError::ExplicitUserConfirmationRequired);
        }
        _ => {}
    }

    let ed_sk = SigningKey::from_bytes(ed25519_seed);
    match ml_dsa_seed {
        Some(pq_seed) => Ok(UnverifiedTx::sign_hybrid(
            chain_id, &ed_sk, pq_seed, nonce, payload,
        )?),
        None => Ok(UnverifiedTx::sign_ed25519(chain_id, &ed_sk, nonce, payload)),
    }
}

/// Verifies a `NodeStateSummary` returned by `swal-node` (`GET /v1/state/summary`)
/// against a locally reconstructed `SwalState`, checking `state_root` and economic invariants.
pub fn verify_state_summary(
    summary: &NodeStateSummary,
    local_state: &SwalState,
) -> Result<(), VaultSignerError> {
    let expected_root = local_state.compute_state_root();
    if summary.state_root != expected_root {
        return Err(VaultSignerError::StateRootMismatch {
            expected: expected_root,
            reported: summary.state_root,
        });
    }
    if summary.circulating_swal != local_state.circulating_swal {
        return Err(VaultSignerError::StateSummaryMismatch {
            reason: format!(
                "circulating_swal mismatch: reported {}, local {}",
                summary.circulating_swal.get(),
                local_state.circulating_swal.get()
            ),
        });
    }
    if summary.total_burned != local_state.total_burned {
        return Err(VaultSignerError::StateSummaryMismatch {
            reason: format!(
                "total_burned mismatch: reported {}, local {}",
                summary.total_burned.get(),
                local_state.total_burned.get()
            ),
        });
    }
    if summary.incentive_pool_swal != local_state.incentive_pool.balance {
        return Err(VaultSignerError::StateSummaryMismatch {
            reason: format!(
                "incentive_pool_swal mismatch: reported {}, local {}",
                summary.incentive_pool_swal.get(),
                local_state.incentive_pool.balance.get()
            ),
        });
    }
    if summary.dataset_count != local_state.datasets.len() {
        return Err(VaultSignerError::StateSummaryMismatch {
            reason: format!(
                "dataset_count mismatch: reported {}, local {}",
                summary.dataset_count,
                local_state.datasets.len()
            ),
        });
    }
    Ok(())
}

/// Verifies an on-chain `AccessReceipt` returned by `swal-node` before trusting dataset access.
pub fn verify_access_receipt(
    receipt: &AccessReceipt,
    expected_dataset_id: Hash32,
    expected_buyer: AccountId,
    expected_content_hash: Option<Hash32>,
) -> Result<(), VaultSignerError> {
    if receipt.dataset_id != expected_dataset_id {
        return Err(VaultSignerError::ReceiptMismatch {
            reason: "receipt dataset_id does not match requested dataset".into(),
        });
    }
    if receipt.buyer != expected_buyer {
        return Err(VaultSignerError::ReceiptMismatch {
            reason: "receipt buyer does not match vault account".into(),
        });
    }
    if let Some(expected_hash) = expected_content_hash {
        if receipt.content_hash != expected_hash {
            return Err(VaultSignerError::ReceiptMismatch {
                reason: "receipt content_hash does not match expected .swalpack digest".into(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use swal_chain::{
        sha256_domain, AmmPool, AuthoritySet, BasisPoints, GenesisAccount, SignatureSuite,
        SwalChain, SwapDirection, SWAL_UNIT,
    };

    use super::*;

    const TEST_CHAIN_ID: ChainId = ChainId::new(202605);

    fn build_test_chain(vault_id: AccountId) -> (SwalChain, SigningKey, AccountId) {
        let auth1 = SigningKey::from_bytes(&[1u8; 32]);
        let auth2 = SigningKey::from_bytes(&[2u8; 32]);
        let authorities = AuthoritySet::new(
            vec![
                AccountId(auth1.verifying_key().to_bytes()),
                AccountId(auth2.verifying_key().to_bytes()),
            ],
            2,
        )
        .expect("authorities");
        let amm = AmmPool::new(
            MicroSwal::new(10_000_000 * SWAL_UNIT),
            MicroUsdc::new(2_000_000 * SWAL_UNIT),
        )
        .expect("amm");

        let recipient = AccountId(
            SigningKey::from_bytes(&[99u8; 32])
                .verifying_key()
                .to_bytes(),
        );
        let chain = SwalChain::new_genesis_with_incentive_pool(
            TEST_CHAIN_ID,
            authorities,
            &auth1,
            1_700_000_000,
            vec![GenesisAccount {
                account_id: vault_id,
                swal_balance: MicroSwal::new(50_000 * SWAL_UNIT),
                usdc_balance: MicroUsdc::new(10_000 * SWAL_UNIT),
                karma: BasisPoints::ZERO_FEE_THRESHOLD,
                is_verified_operator: true,
                vesting: None,
            }],
            amm,
            MicroSwal::new(100_000 * SWAL_UNIT),
            MicroSwal::new(10_000 * SWAL_UNIT),
        )
        .expect("genesis");
        (chain, auth1, recipient)
    }

    #[test]
    fn test_create_session_delegation_verifies_in_swal_chain() {
        let vault_ed_seed = [41u8; 32];
        let vault_pq_seed = [42u8; 32];
        let (vault_id, vault_pq_pk) = derive_hybrid_identity(&vault_ed_seed, &vault_pq_seed);

        let pwa_sk = SigningKey::from_bytes(&[77u8; 32]);
        let pwa_id = AccountId(pwa_sk.verifying_key().to_bytes());

        let (mut chain, auth1, _) = build_test_chain(vault_id);

        // Register hybrid ML-DSA-65 public key on-chain (explicitly confirmed in Vault).
        let reg_tx = sign_chain_tx(
            TEST_CHAIN_ID,
            &vault_ed_seed,
            None,
            Nonce::new(0),
            TxPayload::RegisterHybridKey {
                ml_dsa_65_pubkey: vault_pq_pk.clone(),
            },
            true,
        )
        .expect("sign register hybrid key");
        chain
            .produce_block(&auth1, 1_700_000_010, vec![reg_tx])
            .expect("commit hybrid key");

        // Vault issues hybrid-signed SessionDelegation for Fi'ze PWA.
        let delegation = create_session_delegation(
            TEST_CHAIN_ID,
            &vault_ed_seed,
            &vault_pq_seed,
            pwa_id,
            AppSource::Fize,
            10,
            chain.height(),
            BlockHeight::new(50),
            Nonce::new(0),
        )
        .expect("create hybrid delegation");
        assert!(matches!(
            delegation.signature,
            SignatureSuite::HybridEd25519MlDsa65 { .. }
        ));

        // 1) Local verification in crypto-pq passes.
        verify_session_delegation(
            &delegation,
            TEST_CHAIN_ID,
            Some(&vault_pq_pk),
            chain.height(),
        )
        .expect("delegation must verify locally");

        // 2) Full on-chain verification in swal-chain passes via DelegatedAttestEvent.
        let batch_hash = sha256_domain(b"FIZE_BATCH", &[b"orders-2026-12-03"]);
        let pwa_tx = UnverifiedTx::sign_ed25519(
            TEST_CHAIN_ID,
            &pwa_sk,
            Nonce::new(0),
            TxPayload::DelegatedAttestEvent {
                delegation,
                app: AppSource::Fize,
                batch_hash,
                record_count: 25,
                event_timestamp: 1_700_000_020,
            },
        );
        chain
            .produce_block(&auth1, 1_700_000_020, vec![pwa_tx])
            .expect("delegated attestation must succeed on-chain");
        assert!(chain.state.attestations.contains_key(&batch_hash));
        assert!(chain.verify_chain().is_ok());
    }

    #[test]
    fn test_expired_or_tampered_session_delegation_is_rejected() {
        let vault_ed_seed = [51u8; 32];
        let vault_pq_seed = [52u8; 32];
        let (_, vault_pq_pk) = derive_hybrid_identity(&vault_ed_seed, &vault_pq_seed);
        let pwa_id = AccountId(
            SigningKey::from_bytes(&[88u8; 32])
                .verifying_key()
                .to_bytes(),
        );

        // Creating an already-expired delegation is rejected immediately.
        let expired_create = create_session_delegation(
            TEST_CHAIN_ID,
            &vault_ed_seed,
            &vault_pq_seed,
            pwa_id,
            AppSource::Shelf,
            5,
            BlockHeight::new(20),
            BlockHeight::new(20),
            Nonce::new(0),
        );
        assert!(matches!(
            expired_create,
            Err(VaultSignerError::InvalidDelegationExpiry { .. })
        ));

        let valid = create_session_delegation(
            TEST_CHAIN_ID,
            &vault_ed_seed,
            &vault_pq_seed,
            pwa_id,
            AppSource::GaraG,
            5,
            BlockHeight::new(1),
            BlockHeight::new(10),
            Nonce::new(0),
        )
        .expect("valid delegation");

        // Expired at height 10 -> rejected.
        assert!(matches!(
            verify_session_delegation(
                &valid,
                TEST_CHAIN_ID,
                Some(&vault_pq_pk),
                BlockHeight::new(10)
            ),
            Err(VaultSignerError::DelegationExpired { .. })
        ));

        // Tampering with max_karma_txs -> rejected by cryptographic verification.
        let mut tampered = valid.clone();
        tampered.max_karma_txs = 999;
        assert!(matches!(
            verify_session_delegation(
                &tampered,
                TEST_CHAIN_ID,
                Some(&vault_pq_pk),
                BlockHeight::new(2)
            ),
            Err(VaultSignerError::Chain(SwalError::InvalidSignature))
        ));

        // Tampering with ML-DSA-65 signature bytes -> rejected.
        let mut tampered_pq = valid;
        if let SignatureSuite::HybridEd25519MlDsa65 {
            ref mut ml_dsa_65_sig,
            ..
        } = tampered_pq.signature
        {
            if let Some(first) = ml_dsa_65_sig.first_mut() {
                *first ^= 0xFF;
            }
        }
        assert!(matches!(
            verify_session_delegation(
                &tampered_pq,
                TEST_CHAIN_ID,
                Some(&vault_pq_pk),
                BlockHeight::new(2)
            ),
            Err(VaultSignerError::Chain(SwalError::InvalidSignature))
        ));
    }

    #[test]
    fn test_sign_chain_tx_requires_explicit_confirmation_and_executes_hybrid() {
        let vault_ed_seed = [61u8; 32];
        let vault_pq_seed = [62u8; 32];
        let (vault_id, vault_pq_pk) = derive_hybrid_identity(&vault_ed_seed, &vault_pq_seed);
        let (mut chain, auth1, recipient) = build_test_chain(vault_id);

        // Register hybrid key first.
        let reg_tx = sign_chain_tx(
            TEST_CHAIN_ID,
            &vault_ed_seed,
            None,
            Nonce::new(0),
            TxPayload::RegisterHybridKey {
                ml_dsa_65_pubkey: vault_pq_pk,
            },
            true,
        )
        .expect("register hybrid");
        chain
            .produce_block(&auth1, 1_700_000_010, vec![reg_tx])
            .expect("commit");

        // Unconfirmed TransferSwal, AmmSwap, ListDataset, BuyDatasetAccess MUST fail.
        let unconfirmed_transfer = sign_chain_tx(
            TEST_CHAIN_ID,
            &vault_ed_seed,
            Some(&vault_pq_seed),
            Nonce::new(1),
            TxPayload::TransferSwal {
                to: recipient,
                amount: MicroSwal::new(10 * SWAL_UNIT),
            },
            false,
        );
        assert_eq!(
            unconfirmed_transfer,
            Err(VaultSignerError::ExplicitUserConfirmationRequired)
        );

        let unconfirmed_swap = sign_chain_tx(
            TEST_CHAIN_ID,
            &vault_ed_seed,
            Some(&vault_pq_seed),
            Nonce::new(1),
            TxPayload::AmmSwap {
                direction: SwapDirection::SwalToUsdc,
                amount_in: 100 * SWAL_UNIT,
                min_amount_out: 1,
            },
            false,
        );
        assert_eq!(
            unconfirmed_swap,
            Err(VaultSignerError::ExplicitUserConfirmationRequired)
        );

        // Confirmed hybrid TransferSwal succeeds on-chain.
        let confirmed_transfer = sign_chain_tx(
            TEST_CHAIN_ID,
            &vault_ed_seed,
            Some(&vault_pq_seed),
            Nonce::new(1),
            TxPayload::TransferSwal {
                to: recipient,
                amount: MicroSwal::new(25 * SWAL_UNIT),
            },
            true,
        )
        .expect("sign confirmed hybrid transfer");
        chain
            .produce_block(&auth1, 1_700_000_020, vec![confirmed_transfer])
            .expect("commit hybrid transfer");
        assert_eq!(
            chain.account(&recipient).swal_balance,
            MicroSwal::new(25 * SWAL_UNIT)
        );
        assert!(chain.verify_chain().is_ok());
    }

    #[test]
    fn test_verify_state_summary_and_access_receipt() {
        let vault_ed_seed = [71u8; 32];
        let vault_pq_seed = [72u8; 32];
        let (vault_id, _) = derive_hybrid_identity(&vault_ed_seed, &vault_pq_seed);
        let (chain, _, _) = build_test_chain(vault_id);

        let valid_summary = NodeStateSummary {
            height: chain.height(),
            state_root: chain.state.compute_state_root(),
            circulating_swal: chain.state.circulating_swal,
            total_burned: chain.state.total_burned,
            amm_reserve_swal: chain.state.amm.reserve_swal,
            amm_reserve_usdc: chain.state.amm.reserve_usdc,
            incentive_pool_swal: chain.state.incentive_pool.balance,
            dataset_count: chain.state.datasets.len(),
            attestation_count: chain.state.attestations.len(),
            pending_bridge_settlements: chain.state.pending_bridge_settlements.len(),
        };
        verify_state_summary(&valid_summary, &chain.state).expect("authentic summary must pass");

        let mut forged_summary = valid_summary;
        forged_summary.state_root = Hash32([0xAAu8; 32]);
        assert!(matches!(
            verify_state_summary(&forged_summary, &chain.state),
            Err(VaultSignerError::StateRootMismatch { .. })
        ));

        let ds_id = sha256_domain(b"DS", &[b"xavier-pack-1"]);
        let content_hash = sha256_domain(b"CONTENT", &[b"pack-bytes"]);
        let receipt = AccessReceipt {
            dataset_id: ds_id,
            buyer: vault_id,
            purchased_at_height: BlockHeight::new(5),
            price_paid_swal: MicroSwal::new(100 * SWAL_UNIT),
            content_hash,
        };
        verify_access_receipt(&receipt, ds_id, vault_id, Some(content_hash))
            .expect("valid receipt must pass");
        assert!(matches!(
            verify_access_receipt(&receipt, ds_id, vault_id, Some(Hash32([0xBBu8; 32]))),
            Err(VaultSignerError::ReceiptMismatch { .. })
        ));
    }
}

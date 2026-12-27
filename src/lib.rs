#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::float_arithmetic,
    clippy::arithmetic_side_effects
)]

//! SWAL Network v0.5.0 — Deterministic App-Chain, IncentivePool, Data Marketplace & HTTP/RPC Node.
//!
//! Feature flags:
//! - `default = ["node"]`: Full node with `tokio`, `axum`, WAL `storage`, `sync`, `rpc`, and `swal-node`.
//! - `wasm`: Pure deterministic core (`types`, `crypto`, `vesting`, `amm`, `governance`, `marketplace`, `state`)
//!   targeting `wasm32-unknown-unknown` for browser apps without `std::fs` or `tokio`.

pub mod amm;
pub mod crypto;
pub mod governance;
pub mod marketplace;
#[cfg(feature = "node")]
pub mod node;
#[cfg(feature = "node")]
pub mod rpc;
pub mod state;
#[cfg(feature = "node")]
pub mod storage;
#[cfg(feature = "node")]
pub mod sync;
pub mod types;
pub mod vesting;

pub use amm::{AmmPool, PendingBridgeSettlement, SwapDirection, SwapOutcome};
pub use crypto::{
    AppSource, Fips204MlDsa65Verifier, ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SEED_LEN,
    ML_DSA_65_SIG_LEN, PqVerifier, SessionDelegation, SignatureSuite, TxPayload, UnverifiedTx,
    VerifiedTx, compute_merkle_root, governance_action_message, ml_dsa_65_pubkey_from_seed,
    ml_dsa_65_sign_from_seed, sha256_domain,
};
pub use governance::{
    AuthoritySet, GovernanceApproval, PauseFlags, ProposerSchedule, SecurityAlert,
};
pub use marketplace::{
    AccessReceipt, DatasetListing, MARKETPLACE_BURN_BPS, MARKETPLACE_CREATOR_BPS,
    MARKETPLACE_POOL_BPS, MAX_RESOURCE_KIND_LEN, SaleSplit, compute_sale_split,
    validate_resource_kind,
};
#[cfg(feature = "node")]
pub use node::{NodeHealthReport, NodeMode, SwalNode};
#[cfg(feature = "node")]
pub use rpc::{
    AccountResponse, AttestationLookupResponse, BlockSummaryResponse,
    DEFAULT_TX_ADMISSION_WINDOW_SECS, DEFAULT_TX_MAX_GLOBAL_PER_WINDOW,
    DEFAULT_TX_MAX_OFFLINE_QUEUE, DEFAULT_TX_MAX_PER_SENDER_PER_WINDOW,
    DEFAULT_TX_MAX_TRACKED_SENDERS, ErrorResponse, MAX_TX_ADMISSION_WINDOW_SECS,
    MAX_TX_MAX_GLOBAL_PER_WINDOW, MAX_TX_MAX_OFFLINE_QUEUE, MAX_TX_MAX_PER_SENDER_PER_WINDOW,
    MAX_TX_MAX_TRACKED_SENDERS, MarketplaceAccessResponse, ReadyResponse, RpcContext,
    StateSummaryResponse, TxAdmissionConfig, TxAdmissionLimiter, TxSubmitResponse, build_router,
};
pub use state::{
    AccountState, AttestationRecord, BlockHeader, DraftBlock, GenesisAccount, IncentivePool,
    SealedBlock, SwalChain, SwalState,
};
#[cfg(feature = "node")]
pub use storage::{RecoveryReport, StateSnapshot, StorageBackend, StorageMode, WalFileStorage};
#[cfg(feature = "node")]
pub use sync::{
    EdgeMeshChannel, HttpBatchChannel, OfflineTxQueue, ResilientTransport, TransportChannel,
    TransportKind, WsRelayChannel,
};
pub use types::{
    AMM_HALF_FEE_BPS, AMM_TOTAL_FEE_BPS, ATTESTATION_FEE_SWAL, AccountId, BPS_DENOM, BasisPoints,
    BlockHeight, ChainId, DEFAULT_EPOCH_BLOCKS, DEFAULT_MAX_INCENTIVE_PER_EPOCH,
    DEFAULT_MAX_KARMA_PER_EPOCH, DEFAULT_MAX_PRICE_IMPACT_BPS, EMPTY_MERKLE_ROOT, Hash32, MAX_BPS,
    MicroSwal, MicroUsdc, Nonce, SUPPLY_CAP, SWAL_UNIT, SwalError, ZERO_FEE_KARMA_THRESHOLD,
    checked_ceil_div_u128, decode_hex_32, encode_hex_32,
};
pub use vesting::{VestingSchedule, VestingWithdrawal};

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects
)]
mod tests {
    use ed25519_dalek::SigningKey;

    use super::*;

    const CHAIN_ID: ChainId = ChainId::new(202604);

    fn keypair(seed: u8) -> (SigningKey, AccountId) {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let id = AccountId(sk.verifying_key().to_bytes());
        (sk, id)
    }

    struct TestFixture {
        chain: SwalChain,
        auth1: (SigningKey, AccountId),
        auth2: (SigningKey, AccountId),
        auth3: (SigningKey, AccountId),
        alice: (SigningKey, AccountId),
        bob: (SigningKey, AccountId),
        team: (SigningKey, AccountId),
    }

    fn setup_fixture() -> TestFixture {
        let auth1 = keypair(1);
        let auth2 = keypair(2);
        let auth3 = keypair(3);
        let alice = keypair(10);
        let bob = keypair(11);
        let team = keypair(12);

        let authorities = AuthoritySet::new(vec![auth1.1, auth2.1, auth3.1], 2).unwrap();
        let amm = AmmPool::new(
            MicroSwal::new(10_000_000 * SWAL_UNIT),
            MicroUsdc::new(2_000_000 * SWAL_UNIT),
        )
        .unwrap();

        let chain = SwalChain::new_genesis(
            CHAIN_ID,
            authorities,
            &auth1.0,
            1_700_000_000,
            vec![
                GenesisAccount {
                    account_id: alice.1,
                    swal_balance: MicroSwal::new(1_000_000 * SWAL_UNIT),
                    usdc_balance: MicroUsdc::new(500_000 * SWAL_UNIT),
                    karma: BasisPoints::new(500).unwrap(),
                    is_verified_operator: false,
                    vesting: None,
                },
                GenesisAccount {
                    account_id: bob.1,
                    swal_balance: MicroSwal::new(100 * SWAL_UNIT),
                    usdc_balance: MicroUsdc::ZERO,
                    karma: BasisPoints::ZERO_FEE_THRESHOLD,
                    is_verified_operator: true,
                    vesting: None,
                },
                GenesisAccount {
                    account_id: team.1,
                    swal_balance: MicroSwal::new(100_000 * SWAL_UNIT),
                    usdc_balance: MicroUsdc::ZERO,
                    karma: BasisPoints::ZERO,
                    is_verified_operator: false,
                    vesting: Some(
                        VestingSchedule::new(
                            MicroSwal::new(100_000 * SWAL_UNIT),
                            BlockHeight::new(5),
                            BlockHeight::new(10),
                        )
                        .unwrap(),
                    ),
                },
            ],
            amm,
        )
        .unwrap();

        TestFixture {
            chain,
            auth1,
            auth2,
            auth3,
            alice,
            bob,
            team,
        }
    }

    #[test]
    fn test_hex_serde_for_account_id_and_hash32_map_keys() {
        let (_, id) = keypair(42);
        let h = sha256_domain(b"HEX", &[b"payload"]);

        let id_json = serde_json::to_string(&id).unwrap();
        assert_eq!(id_json.len(), 66);
        let decoded_id: AccountId = serde_json::from_str(&id_json).unwrap();
        assert_eq!(decoded_id, id);

        let h_json = serde_json::to_string(&h).unwrap();
        let decoded_h: Hash32 = serde_json::from_str(&h_json).unwrap();
        assert_eq!(decoded_h, h);

        assert!(serde_json::from_str::<AccountId>("\"abcd\"").is_err());
        assert!(serde_json::from_str::<Hash32>(&format!("\"{}\"", "z".repeat(64))).is_err());
        assert!(serde_json::from_str::<AccountId>(&format!("\"{}\"", "A".repeat(64))).is_err());

        let fx = setup_fixture();
        let state_json = serde_json::to_string(&fx.chain.state).unwrap();
        let decoded_state: SwalState = serde_json::from_str(&state_json).unwrap();
        assert_eq!(decoded_state, fx.chain.state);
    }

    #[test]
    fn test_hybrid_ed25519_ml_dsa_65_enforcement_and_downgrade_rejection() {
        let mut fx = setup_fixture();
        let pq_seed = [0x42u8; ML_DSA_65_SEED_LEN];
        let pq_pubkey = ml_dsa_65_pubkey_from_seed(&pq_seed);
        assert_eq!(pq_pubkey.len(), ML_DSA_65_PUBLIC_KEY_LEN);

        // 1. Register ML-DSA-65 public key on Bob's account (classical Ed25519 tx).
        let reg_tx = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.bob.0,
            Nonce::new(0),
            TxPayload::RegisterHybridKey {
                ml_dsa_65_pubkey: pq_pubkey,
            },
        );
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_010, vec![reg_tx])
            .unwrap();

        // 2. Downgrade attack: Bob sends classical-only Ed25519 tx -> MUST fail with HybridSignatureRequired.
        let classical_only = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.bob.0,
            Nonce::new(1),
            TxPayload::AttestEvent {
                app: AppSource::Fize,
                batch_hash: sha256_domain(b"PQ", &[b"downgrade-attempt"]),
                record_count: 5,
                event_timestamp: 1_700_000_015,
            },
        );
        assert_eq!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_020, vec![classical_only]),
            Err(SwalError::HybridSignatureRequired)
        );

        // 3. Valid hybrid Ed25519 + ML-DSA-65 tx succeeds and passes full verify_chain().
        let hybrid_tx = UnverifiedTx::sign_hybrid(
            CHAIN_ID,
            &fx.bob.0,
            &pq_seed,
            Nonce::new(1),
            TxPayload::AttestEvent {
                app: AppSource::Fize,
                batch_hash: sha256_domain(b"PQ", &[b"hybrid-fize-batch-1"]),
                record_count: 25,
                event_timestamp: 1_700_000_025,
            },
        )
        .unwrap();
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_030, vec![hybrid_tx])
            .unwrap();

        // 4. Tampering with ML-DSA-65 signature fails verification even with valid Ed25519 sig.
        let mut bad_pq_tx = UnverifiedTx::sign_hybrid(
            CHAIN_ID,
            &fx.bob.0,
            &pq_seed,
            Nonce::new(2),
            TxPayload::AttestEvent {
                app: AppSource::Fize,
                batch_hash: sha256_domain(b"PQ", &[b"tampered-pq-batch"]),
                record_count: 1,
                event_timestamp: 1_700_000_035,
            },
        )
        .unwrap();
        if let SignatureSuite::HybridEd25519MlDsa65 {
            ref mut ml_dsa_65_sig,
            ..
        } = bad_pq_tx.signature
        {
            ml_dsa_65_sig[0] ^= 0xFF;
        }
        assert_eq!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_040, vec![bad_pq_tx]),
            Err(SwalError::InvalidSignature)
        );
        assert!(fx.chain.verify_chain().is_ok());
    }

    #[test]
    fn test_swal_vault_session_delegation_scope_expiry_and_anti_toctou() {
        let mut fx = setup_fixture();
        let pwa_delegate = keypair(77);

        // SWAL Vault (Bob's hardware-backed master key) issues a scoped delegation for Fi'ze
        // valid until height 3 with max 2 karma txs.
        let delegation = SessionDelegation::sign_ed25519(
            CHAIN_ID,
            &fx.bob.0,
            pwa_delegate.1,
            AppSource::Fize,
            2,
            BlockHeight::new(3),
            Nonce::new(0),
        );

        // 1. Valid delegated AttestEvent by PWA delegate passes at height 1 (uses Bob's zero-fee Karma).
        let batch1 = sha256_domain(b"DELEG", &[b"fize-pwa-batch-1"]);
        let deleg_tx1 = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &pwa_delegate.0,
            Nonce::new(0),
            TxPayload::DelegatedAttestEvent {
                delegation: delegation.clone(),
                app: AppSource::Fize,
                batch_hash: batch1,
                record_count: 12,
                event_timestamp: 1_700_000_010,
            },
        );
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_010, vec![deleg_tx1])
            .unwrap();
        assert!(fx.chain.state.attestations.contains_key(&batch1));
        assert!(fx.chain.account(&pwa_delegate.1).is_delegated_agent);

        // 2. Scope violation: delegation cannot authorize TransferSwal or a different AppSource.
        let forbidden_transfer = TxPayload::TransferSwal {
            to: fx.alice.1,
            amount: MicroSwal::new(10 * SWAL_UNIT),
        };
        assert!(matches!(
            forbidden_transfer.ensure_delegation_scope(),
            Err(SwalError::DelegationScopeViolation { .. })
        ));

        let wrong_app_tx = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &pwa_delegate.0,
            Nonce::new(1),
            TxPayload::DelegatedAttestEvent {
                delegation: delegation.clone(),
                app: AppSource::GaraG, // delegation only allows Fize
                batch_hash: sha256_domain(b"DELEG", &[b"wrong-app"]),
                record_count: 1,
                event_timestamp: 1_700_000_015,
            },
        );
        assert!(matches!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_020, vec![wrong_app_tx]),
            Err(SwalError::DelegationScopeViolation { .. })
        ));

        // 3. Anti-TOCTOU: if delegator revokes delegation earlier in the SAME block,
        //    subsequent delegated tx in that same block MUST be rejected atomically.
        let revoke_tx = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.bob.0,
            Nonce::new(0),
            TxPayload::RevokeDelegation {
                delegation_id: delegation.delegation_id(CHAIN_ID),
            },
        );
        let race_deleg_tx = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &pwa_delegate.0,
            Nonce::new(1),
            TxPayload::DelegatedAttestEvent {
                delegation: delegation.clone(),
                app: AppSource::Fize,
                batch_hash: sha256_domain(b"DELEG", &[b"toctou-race"]),
                record_count: 1,
                event_timestamp: 1_700_000_020,
            },
        );
        assert!(matches!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_020, vec![revoke_tx, race_deleg_tx]),
            Err(SwalError::DelegationRevoked { .. })
        ));

        // 4. Expiration: advance to height 3 (== expires_at_height) -> delegation MUST fail.
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_020, vec![])
            .unwrap();
        let expired_tx = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &pwa_delegate.0,
            Nonce::new(1),
            TxPayload::DelegatedAttestEvent {
                delegation,
                app: AppSource::Fize,
                batch_hash: sha256_domain(b"DELEG", &[b"expired-batch"]),
                record_count: 1,
                event_timestamp: 1_700_000_030,
            },
        );
        assert!(matches!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_030, vec![expired_tx]),
            Err(SwalError::DelegationExpired {
                expires_at: 3,
                current: 3
            })
        ));
        assert!(fx.chain.verify_chain().is_ok());
    }

    #[test]
    fn test_honeypot_active_detection_alert_and_agent_auto_slashing() {
        let mut fx = setup_fixture();
        let honeypot = keypair(88);
        let rogue_agent = keypair(89);

        // Register honeypot address via 2-of-3 multisig.
        let hp_nonce = 1;
        let hp_expires = BlockHeight::new(10);
        let hp_msg = governance_action_message(
            CHAIN_ID,
            b"REGISTER_HONEYPOT",
            hp_nonce,
            hp_expires,
            &[honeypot.1.as_bytes()],
        );
        let reg_hp = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.auth1.0,
            Nonce::new(0),
            TxPayload::RegisterHoneypot {
                honeypot: honeypot.1,
                governance_nonce: hp_nonce,
                expires_at_height: hp_expires,
                approvals: vec![
                    GovernanceApproval::sign_ed25519(&fx.auth1.0, &hp_msg),
                    GovernanceApproval::sign_ed25519(&fx.auth2.0, &hp_msg),
                ],
            },
        );
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_010, vec![reg_hp])
            .unwrap();
        assert!(fx.chain.state.honeypot_accounts.contains(&honeypot.1));

        // Seed rogue_agent as a delegated agent with Karma and SWAL balance.
        fx.chain.state.accounts.insert(
            rogue_agent.1,
            AccountState {
                nonce: Nonce::ZERO,
                swal_balance: MicroSwal::new(500 * SWAL_UNIT),
                usdc_balance: MicroUsdc::ZERO,
                karma: BasisPoints::new(2_000).unwrap(),
                is_verified_operator: true,
                is_delegated_agent: true,
                ..AccountState::default()
            },
        );

        // Rogue agent attempts TransferSwal touching the honeypot address -> MUST fail,
        // emit a SecurityAlert, and auto-slash Karma to 0 without moving funds.
        let trap_tx = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &rogue_agent.0,
            Nonce::new(0),
            TxPayload::TransferSwal {
                to: honeypot.1,
                amount: MicroSwal::new(10 * SWAL_UNIT),
            },
        );
        let verified = fx.chain.state.verify_tx(trap_tx).unwrap();
        let err = fx
            .chain
            .state
            .apply_tx(&verified, BlockHeight::new(2))
            .unwrap_err();

        assert_eq!(
            err,
            SwalError::HoneypotTriggered {
                honeypot: honeypot.1,
                actor: rogue_agent.1,
                auto_slashed: true,
            }
        );
        assert_eq!(fx.chain.account(&rogue_agent.1).karma, BasisPoints::ZERO);
        assert_eq!(
            fx.chain.account(&rogue_agent.1).swal_balance,
            MicroSwal::new(500 * SWAL_UNIT)
        );
        assert_eq!(fx.chain.account(&honeypot.1).swal_balance, MicroSwal::ZERO);
        assert_eq!(fx.chain.state.security_alerts.len(), 1);
    }

    #[test]
    fn test_genesis_supply_cap_enforced() {
        let auth1 = keypair(1);
        let whale = keypair(99);
        let authorities = AuthoritySet::new(vec![auth1.1], 1).unwrap();
        let amm = AmmPool::new(MicroSwal::new(1), MicroUsdc::new(1_000)).unwrap();

        let err = SwalChain::new_genesis(
            CHAIN_ID,
            authorities,
            &auth1.0,
            1_700_000_000,
            vec![GenesisAccount {
                account_id: whale.1,
                swal_balance: MicroSwal::new(SUPPLY_CAP),
                usdc_balance: MicroUsdc::ZERO,
                karma: BasisPoints::ZERO,
                is_verified_operator: false,
                vesting: None,
            }],
            amm,
        )
        .unwrap_err();

        assert!(matches!(err, SwalError::SupplyCapExceeded { .. }));
    }

    #[test]
    fn test_genesis_transfers_incremental_nonce_and_json_roundtrip() {
        let mut fx = setup_fixture();

        let tx0 = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.alice.0,
            Nonce::new(0),
            TxPayload::TransferSwal {
                to: fx.bob.1,
                amount: MicroSwal::new(250 * SWAL_UNIT),
            },
        );
        let tx1 = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.alice.0,
            Nonce::new(1),
            TxPayload::TransferSwal {
                to: fx.bob.1,
                amount: MicroSwal::new(50 * SWAL_UNIT),
            },
        );

        let sealed = fx
            .chain
            .produce_block(&fx.auth1.0, 1_700_000_010, vec![tx0, tx1])
            .unwrap()
            .clone();

        assert_eq!(fx.chain.height(), BlockHeight::new(1));
        assert_eq!(fx.chain.account(&fx.alice.1).nonce, Nonce::new(2));
        assert_eq!(
            fx.chain.account(&fx.bob.1).swal_balance,
            MicroSwal::new(400 * SWAL_UNIT)
        );
        assert!(fx.chain.verify_chain().is_ok());

        let json = serde_json::to_string(&sealed).unwrap();
        let decoded: SealedBlock = serde_json::from_str(&json).unwrap();
        assert_eq!(sealed, decoded);
    }

    #[test]
    fn test_adversarial_tampered_sig_replay_and_overspend() {
        let mut fx = setup_fixture();

        let mut tampered = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.alice.0,
            Nonce::new(0),
            TxPayload::TransferSwal {
                to: fx.bob.1,
                amount: MicroSwal::new(10 * SWAL_UNIT),
            },
        );
        if let SignatureSuite::Ed25519Strict { ref mut signature } = tampered.signature {
            signature[0] ^= 0xFF;
        }
        assert_eq!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_010, vec![tampered]),
            Err(SwalError::InvalidSignature)
        );

        let valid = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.alice.0,
            Nonce::new(0),
            TxPayload::TransferSwal {
                to: fx.bob.1,
                amount: MicroSwal::new(10 * SWAL_UNIT),
            },
        );
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_010, vec![valid.clone()])
            .unwrap();
        assert_eq!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_020, vec![valid]),
            Err(SwalError::InvalidNonce {
                expected: 1,
                got: 0
            })
        );

        let overspend = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.alice.0,
            Nonce::new(1),
            TxPayload::TransferSwal {
                to: fx.bob.1,
                amount: MicroSwal::new(999_999_999 * SWAL_UNIT),
            },
        );
        assert!(matches!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_030, vec![overspend]),
            Err(SwalError::InsufficientBalance { .. })
        ));
        assert_eq!(fx.chain.account(&fx.alice.1).nonce, Nonce::new(1));
        assert!(fx.chain.verify_chain().is_ok());
    }

    #[test]
    fn test_adversarial_vesting_cliff_and_verifiable_withdrawals() {
        let mut fx = setup_fixture();

        let locked_tx = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.team.0,
            Nonce::new(0),
            TxPayload::TransferSwal {
                to: fx.bob.1,
                amount: MicroSwal::new(1),
            },
        );
        assert!(matches!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_010, vec![locked_tx]),
            Err(SwalError::VestingLocked {
                needed: 1,
                spendable: 0,
                ..
            })
        ));

        for i in 1..=4u64 {
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_000 + i * 10, vec![])
                .unwrap();
        }

        let too_much = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.team.0,
            Nonce::new(0),
            TxPayload::TransferSwal {
                to: fx.bob.1,
                amount: MicroSwal::new(50_001 * SWAL_UNIT),
            },
        );
        assert!(matches!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_050, vec![too_much]),
            Err(SwalError::VestingLocked { .. })
        ));

        let unlock = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.team.0,
            Nonce::new(0),
            TxPayload::TransferSwal {
                to: fx.bob.1,
                amount: MicroSwal::new(50_000 * SWAL_UNIT),
            },
        );
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_050, vec![unlock])
            .unwrap();

        let team_vesting = fx.chain.account(&fx.team.1).vesting.unwrap();
        assert_eq!(team_vesting.withdrawals.len(), 1);
        assert_eq!(
            team_vesting.total_withdrawn().unwrap(),
            MicroSwal::new(50_000 * SWAL_UNIT)
        );
        assert!(fx.chain.verify_chain().is_ok());
    }

    #[test]
    fn test_adversarial_sybil_attestation_karma_transfer_and_epoch_cap() {
        let mut fx = setup_fixture();

        let karma_tx = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.bob.0,
            Nonce::new(0),
            TxPayload::TransferKarma {
                to: fx.alice.1,
                amount: BasisPoints::new(100).unwrap(),
            },
        );
        assert_eq!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_010, vec![karma_tx]),
            Err(SwalError::KarmaNonTransferable)
        );

        let karma_before = fx.chain.account(&fx.alice.1).karma;
        let attest_tx = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.alice.0,
            Nonce::new(0),
            TxPayload::AttestEvent {
                app: AppSource::Shelf,
                batch_hash: sha256_domain(b"TEST", &[b"sybil-batch-1"]),
                record_count: 10,
                event_timestamp: 1_700_000_012,
            },
        );
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_015, vec![attest_tx])
            .unwrap();
        assert_eq!(fx.chain.account(&fx.alice.1).karma, karma_before);
        assert_eq!(
            fx.chain.state.total_burned,
            MicroSwal::new(ATTESTATION_FEE_SWAL)
        );

        let proof1 = sha256_domain(b"WORK", &[b"proof-1"]);
        let delta = BasisPoints::new(400).unwrap();
        let zero_reward = MicroSwal::ZERO;
        let gov_nonce1 = 1;
        let gov_expires = BlockHeight::new(20);
        let msg1 = governance_action_message(
            CHAIN_ID,
            b"CREDIT_VERIFIED_WORK",
            gov_nonce1,
            gov_expires,
            &[
                fx.alice.1.as_bytes(),
                &delta.get().to_le_bytes(),
                &zero_reward.get().to_le_bytes(),
                proof1.as_bytes(),
            ],
        );
        let credit1 = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.auth1.0,
            Nonce::new(0),
            TxPayload::CreditVerifiedWork {
                target: fx.alice.1,
                karma_delta: delta,
                base_reward_swal: zero_reward,
                work_proof_hash: proof1,
                governance_nonce: gov_nonce1,
                expires_at_height: gov_expires,
                approvals: vec![
                    GovernanceApproval::sign_ed25519(&fx.auth1.0, &msg1),
                    GovernanceApproval::sign_ed25519(&fx.auth2.0, &msg1),
                ],
            },
        );
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_020, vec![credit1])
            .unwrap();
        assert_eq!(fx.chain.account(&fx.alice.1).karma.get(), 900);

        let proof2 = sha256_domain(b"WORK", &[b"proof-2"]);
        let delta2 = BasisPoints::new(200).unwrap();
        let gov_nonce2 = 2;
        let msg2 = governance_action_message(
            CHAIN_ID,
            b"CREDIT_VERIFIED_WORK",
            gov_nonce2,
            gov_expires,
            &[
                fx.alice.1.as_bytes(),
                &delta2.get().to_le_bytes(),
                &zero_reward.get().to_le_bytes(),
                proof2.as_bytes(),
            ],
        );
        let credit_over_cap = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.auth1.0,
            Nonce::new(1),
            TxPayload::CreditVerifiedWork {
                target: fx.alice.1,
                karma_delta: delta2,
                base_reward_swal: zero_reward,
                work_proof_hash: proof2,
                governance_nonce: gov_nonce2,
                expires_at_height: gov_expires,
                approvals: vec![
                    GovernanceApproval::sign_ed25519(&fx.auth1.0, &msg2),
                    GovernanceApproval::sign_ed25519(&fx.auth3.0, &msg2),
                ],
            },
        );
        assert!(matches!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_025, vec![credit_over_cap]),
            Err(SwalError::KarmaEpochCapExceeded {
                earned: 400,
                requested: 200,
                cap: 500
            })
        ));
    }

    #[test]
    fn test_governance_m_of_n_multisig_and_block_proposer_signature() {
        let mut fx = setup_fixture();
        let fraud_hash = sha256_domain(b"FRAUD", &[b"proof-bob"]);
        let gov_nonce = 1;
        let gov_expires = BlockHeight::new(20);
        let msg = governance_action_message(
            CHAIN_ID,
            b"SLASH_KARMA",
            gov_nonce,
            gov_expires,
            &[fx.bob.1.as_bytes(), fraud_hash.as_bytes()],
        );

        let one_sig = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.auth1.0,
            Nonce::new(0),
            TxPayload::SlashKarma {
                target: fx.bob.1,
                fraud_proof_hash: fraud_hash,
                governance_nonce: gov_nonce,
                expires_at_height: gov_expires,
                approvals: vec![GovernanceApproval::sign_ed25519(&fx.auth1.0, &msg)],
            },
        );
        assert_eq!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_010, vec![one_sig]),
            Err(SwalError::InsufficientMultisigApprovals {
                valid: 1,
                required: 2
            })
        );

        let dup_sig = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.auth1.0,
            Nonce::new(0),
            TxPayload::SlashKarma {
                target: fx.bob.1,
                fraud_proof_hash: fraud_hash,
                governance_nonce: gov_nonce,
                expires_at_height: gov_expires,
                approvals: vec![
                    GovernanceApproval::sign_ed25519(&fx.auth1.0, &msg),
                    GovernanceApproval::sign_ed25519(&fx.auth1.0, &msg),
                ],
            },
        );
        assert_eq!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_015, vec![dup_sig]),
            Err(SwalError::InsufficientMultisigApprovals {
                valid: 1,
                required: 2
            })
        );

        let two_sigs = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.auth1.0,
            Nonce::new(0),
            TxPayload::SlashKarma {
                target: fx.bob.1,
                fraud_proof_hash: fraud_hash,
                governance_nonce: gov_nonce,
                expires_at_height: gov_expires,
                approvals: vec![
                    GovernanceApproval::sign_ed25519(&fx.auth1.0, &msg),
                    GovernanceApproval::sign_ed25519(&fx.auth2.0, &msg),
                ],
            },
        );
        fx.chain
            .produce_block(&fx.auth2.0, 1_700_000_020, vec![two_sigs])
            .unwrap();
        assert_eq!(fx.chain.account(&fx.bob.1).karma, BasisPoints::ZERO);

        assert_eq!(
            fx.chain.produce_block(&fx.alice.0, 1_700_000_030, vec![]),
            Err(SwalError::Unauthorized)
        );

        let mut corrupted = fx.chain.clone();
        if let SignatureSuite::Ed25519Strict { ref mut signature } =
            corrupted.blocks[1].header.proposer_signature
        {
            signature[0] ^= 0xAA;
        }
        corrupted.blocks[1].hash = corrupted.blocks[1].header.hash();
        assert!(matches!(
            corrupted.verify_chain(),
            Err(SwalError::ChainCorruption { height: 1, .. })
        ));
    }

    #[test]
    fn test_amm_invariant_burn_overflow_circuit_breaker_and_bridge_fallback() {
        let mut fx = setup_fixture();
        let k0 = fx.chain.state.amm.invariant_k().unwrap();

        let swap_in = 100_000 * SWAL_UNIT;
        let expected_burn =
            checked_ceil_div_u128(swap_in * AMM_TOTAL_FEE_BPS, BPS_DENOM).unwrap() / 2;
        let tx_swap = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.alice.0,
            Nonce::new(0),
            TxPayload::AmmSwap {
                direction: SwapDirection::SwalToUsdc,
                amount_in: swap_in,
                min_amount_out: 1,
            },
        );
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_010, vec![tx_swap])
            .unwrap();
        let k1 = fx.chain.state.amm.invariant_k().unwrap();
        assert!(k1 >= k0);
        assert_eq!(fx.chain.state.total_burned, MicroSwal::new(expected_burn));

        let flash_drain = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.alice.0,
            Nonce::new(1),
            TxPayload::AmmSwap {
                direction: SwapDirection::SwalToUsdc,
                amount_in: 800_000 * SWAL_UNIT,
                min_amount_out: 1,
            },
        );
        assert!(matches!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_020, vec![flash_drain]),
            Err(SwalError::PriceImpactCircuitBreaker {
                max_bps: DEFAULT_MAX_PRICE_IMPACT_BPS,
                ..
            })
        ));

        let mut huge_pool =
            AmmPool::new(MicroSwal::new(u128::MAX / 2), MicroUsdc::new(u128::MAX / 2)).unwrap();
        assert_eq!(
            huge_pool.swap_swal_for_usdc(1_000_000, 1, BlockHeight::new(1)),
            Err(SwalError::ArithmeticOverflow)
        );

        fx.chain.state.amm.bridge_online = false;
        let withdraw_tx = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.alice.0,
            Nonce::new(1),
            TxPayload::RequestBridgeWithdraw {
                amount: MicroUsdc::new(1_000 * SWAL_UNIT),
                destination_l2: "base:0x1234".into(),
            },
        );
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_030, vec![withdraw_tx])
            .unwrap();
        assert_eq!(fx.chain.state.pending_bridge_settlements.len(), 1);
    }

    #[test]
    fn test_liveness_proposer_rotation_and_timelocked_pause_non_confiscation() {
        let mut fx = setup_fixture();
        let schedule = ProposerSchedule::new(5_000);

        let (primary_p, is_fb1) = schedule
            .select_proposer(&fx.chain.state.authorities, BlockHeight::new(1), 1_000)
            .unwrap();
        let (standby_p, is_fb2) = schedule
            .select_proposer(&fx.chain.state.authorities, BlockHeight::new(1), 5_000)
            .unwrap();
        assert!(!is_fb1);
        assert!(is_fb2);
        assert_ne!(primary_p, standby_p);

        let flags = PauseFlags {
            pause_amm: true,
            pause_attestations: false,
            pause_transfers: false,
            auto_resume_height: Some(BlockHeight::new(3)),
        };
        let mut f_bytes = Vec::new();
        flags.encode_canonical(&mut f_bytes);
        let pause_nonce = 1;
        let pause_expires = BlockHeight::new(20);
        let msg = governance_action_message(
            CHAIN_ID,
            b"SET_PAUSE_FLAGS",
            pause_nonce,
            pause_expires,
            &[&f_bytes],
        );
        let pause_tx = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.auth1.0,
            Nonce::new(0),
            TxPayload::SetPauseFlags {
                flags,
                governance_nonce: pause_nonce,
                expires_at_height: pause_expires,
                approvals: vec![
                    GovernanceApproval::sign_ed25519(&fx.auth1.0, &msg),
                    GovernanceApproval::sign_ed25519(&fx.auth2.0, &msg),
                ],
            },
        );
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_010, vec![pause_tx])
            .unwrap();

        let blocked_swap = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.alice.0,
            Nonce::new(0),
            TxPayload::AmmSwap {
                direction: SwapDirection::SwalToUsdc,
                amount_in: 10_000 * SWAL_UNIT,
                min_amount_out: 1,
            },
        );
        assert_eq!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_020, vec![blocked_swap]),
            Err(SwalError::SubsystemPaused { subsystem: "amm" })
        );

        let transfer = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.alice.0,
            Nonce::new(0),
            TxPayload::TransferSwal {
                to: fx.bob.1,
                amount: MicroSwal::new(10 * SWAL_UNIT),
            },
        );
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_020, vec![transfer])
            .unwrap();

        let resumed_swap = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.alice.0,
            Nonce::new(1),
            TxPayload::AmmSwap {
                direction: SwapDirection::SwalToUsdc,
                amount_in: 10_000 * SWAL_UNIT,
                min_amount_out: 1,
            },
        );
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_030, vec![resumed_swap])
            .unwrap();
        assert!(fx.chain.verify_chain().is_ok());
    }

    #[test]
    fn test_incentive_pool_karma_weighted_cap_depletion_and_non_withdrawable() {
        let auth1 = keypair(1);
        let auth2 = keypair(2);
        let worker = keypair(40);
        let authorities = AuthoritySet::new(vec![auth1.1, auth2.1], 2).unwrap();
        let amm = AmmPool::new(
            MicroSwal::new(1_000_000 * SWAL_UNIT),
            MicroUsdc::new(200_000 * SWAL_UNIT),
        )
        .unwrap();

        // Genesis-locked IncentivePool: 100 SWAL total, 80 SWAL max per epoch.
        let mut chain = SwalChain::new_genesis_with_incentive_pool(
            CHAIN_ID,
            authorities,
            &auth1.0,
            1_700_000_000,
            vec![GenesisAccount {
                account_id: worker.1,
                swal_balance: MicroSwal::ZERO,
                usdc_balance: MicroUsdc::ZERO,
                karma: BasisPoints::new(4_500).unwrap(),
                is_verified_operator: true,
                vesting: None,
            }],
            amm,
            MicroSwal::new(100 * SWAL_UNIT),
            MicroSwal::new(80 * SWAL_UNIT),
        )
        .unwrap();

        let initial_circulating = chain.state.circulating_swal;

        // 1) Manual withdrawal from IncentivePool is strictly prohibited.
        let bad_withdraw = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &auth1.0,
            Nonce::new(0),
            TxPayload::WithdrawIncentivePool {
                to: worker.1,
                amount: MicroSwal::new(10 * SWAL_UNIT),
            },
        );
        assert_eq!(
            chain.produce_block(&auth1.0, 1_700_000_010, vec![bad_withdraw]),
            Err(SwalError::IncentivePoolNonWithdrawable)
        );

        // 2) CreditVerifiedWork: +500 bps Karma -> 5_000 bps (50% weight) on 100 SWAL base = 50 SWAL.
        let proof1 = sha256_domain(b"WORK_POOL", &[b"fize-optin-batch-1"]);
        let delta1 = BasisPoints::new(500).unwrap();
        let base1 = MicroSwal::new(100 * SWAL_UNIT);
        let gov_expires = BlockHeight::new(20);
        let msg1 = governance_action_message(
            CHAIN_ID,
            b"CREDIT_VERIFIED_WORK",
            1,
            gov_expires,
            &[
                worker.1.as_bytes(),
                &delta1.get().to_le_bytes(),
                &base1.get().to_le_bytes(),
                proof1.as_bytes(),
            ],
        );
        let tx1 = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &auth1.0,
            Nonce::new(0),
            TxPayload::CreditVerifiedWork {
                target: worker.1,
                karma_delta: delta1,
                base_reward_swal: base1,
                work_proof_hash: proof1,
                governance_nonce: 1,
                expires_at_height: gov_expires,
                approvals: vec![
                    GovernanceApproval::sign_ed25519(&auth1.0, &msg1),
                    GovernanceApproval::sign_ed25519(&auth2.0, &msg1),
                ],
            },
        );
        chain
            .produce_block(&auth1.0, 1_700_000_020, vec![tx1])
            .unwrap();
        assert_eq!(chain.account(&worker.1).karma.get(), 5_000);
        assert_eq!(
            chain.account(&worker.1).swal_balance,
            MicroSwal::new(50 * SWAL_UNIT)
        );
        assert_eq!(
            chain.state.incentive_pool.balance,
            MicroSwal::new(50 * SWAL_UNIT)
        );
        assert_eq!(chain.state.circulating_swal, initial_circulating);

        // 3) Exceeding per-epoch cap (50 + 40 = 90 > 80 SWAL) MUST fail cleanly.
        let proof2 = sha256_domain(b"WORK_POOL", &[b"shelf-optin-batch-2"]);
        let delta_zero = BasisPoints::ZERO;
        let base2 = MicroSwal::new(80 * SWAL_UNIT); // 50% of 80 = 40 SWAL
        let msg2 = governance_action_message(
            CHAIN_ID,
            b"CREDIT_VERIFIED_WORK",
            2,
            gov_expires,
            &[
                worker.1.as_bytes(),
                &delta_zero.get().to_le_bytes(),
                &base2.get().to_le_bytes(),
                proof2.as_bytes(),
            ],
        );
        let tx_over_cap = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &auth1.0,
            Nonce::new(1),
            TxPayload::CreditVerifiedWork {
                target: worker.1,
                karma_delta: delta_zero,
                base_reward_swal: base2,
                work_proof_hash: proof2,
                governance_nonce: 2,
                expires_at_height: gov_expires,
                approvals: vec![
                    GovernanceApproval::sign_ed25519(&auth1.0, &msg2),
                    GovernanceApproval::sign_ed25519(&auth2.0, &msg2),
                ],
            },
        );
        assert_eq!(
            chain.produce_block(&auth1.0, 1_700_000_030, vec![tx_over_cap]),
            Err(SwalError::IncentiveEpochCapExceeded {
                released: 50 * SWAL_UNIT,
                requested: 40 * SWAL_UNIT,
                cap: 80 * SWAL_UNIT,
            })
        );

        // 4) Requesting more than remaining pool balance (60 > 50 SWAL) fails with IncentivePoolDepleted
        // and creates zero inflation.
        let proof3 = sha256_domain(b"WORK_POOL", &[b"garag-optin-batch-3"]);
        let base3 = MicroSwal::new(120 * SWAL_UNIT); // 50% of 120 = 60 SWAL > 50 available
        let msg3 = governance_action_message(
            CHAIN_ID,
            b"CREDIT_VERIFIED_WORK",
            3,
            gov_expires,
            &[
                worker.1.as_bytes(),
                &delta_zero.get().to_le_bytes(),
                &base3.get().to_le_bytes(),
                proof3.as_bytes(),
            ],
        );
        let tx_depleted = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &auth1.0,
            Nonce::new(1),
            TxPayload::CreditVerifiedWork {
                target: worker.1,
                karma_delta: delta_zero,
                base_reward_swal: base3,
                work_proof_hash: proof3,
                governance_nonce: 3,
                expires_at_height: gov_expires,
                approvals: vec![
                    GovernanceApproval::sign_ed25519(&auth1.0, &msg3),
                    GovernanceApproval::sign_ed25519(&auth2.0, &msg3),
                ],
            },
        );
        assert_eq!(
            chain.produce_block(&auth1.0, 1_700_000_040, vec![tx_depleted]),
            Err(SwalError::IncentivePoolDepleted {
                requested: 60 * SWAL_UNIT,
                available: 50 * SWAL_UNIT,
            })
        );
        assert_eq!(chain.state.circulating_swal, initial_circulating);
        assert!(chain.verify_chain().is_ok());
    }

    #[test]
    fn test_marketplace_list_buy_split_and_access_receipt() {
        let mut fx = setup_fixture();
        let initial_circulating = fx.chain.state.circulating_swal;
        let alice_before = fx.chain.account(&fx.alice.1).swal_balance;
        let bob_before = fx.chain.account(&fx.bob.1).swal_balance;

        let dataset_id = sha256_domain(b"XAVIER_DATASET", &[b"fize-menu-vectors-2026"]);
        let content_hash = sha256_domain(b"XAVIER_CONTENT", &[b"encrypted-swalpack-hash"]);
        let price = MicroSwal::new(1_000 * SWAL_UNIT);

        // Bob lists dataset metadata (zero private data on-chain).
        let list_tx = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.bob.0,
            Nonce::new(0),
            TxPayload::ListDataset {
                dataset_id,
                content_hash,
                price_swal: price,
                resource_kind: "embeddings".into(),
            },
        );
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_010, vec![list_tx])
            .unwrap();
        assert_eq!(fx.chain.state.datasets.len(), 1);
        assert!(fx.chain.access_receipt(&dataset_id, &fx.alice.1).is_none());

        // Alice buys access: 90% (900 SWAL) to Bob, 8% (80 SWAL) burned, 2% (20 SWAL) to IncentivePool.
        let buy_tx = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.alice.0,
            Nonce::new(0),
            TxPayload::BuyDatasetAccess { dataset_id },
        );
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_020, vec![buy_tx])
            .unwrap();

        assert_eq!(
            fx.chain.account(&fx.alice.1).swal_balance,
            MicroSwal::new(alice_before.get() - 1_000 * SWAL_UNIT)
        );
        assert_eq!(
            fx.chain.account(&fx.bob.1).swal_balance,
            MicroSwal::new(bob_before.get() + 900 * SWAL_UNIT)
        );
        assert_eq!(fx.chain.state.total_burned, MicroSwal::new(80 * SWAL_UNIT));
        assert_eq!(
            fx.chain.state.incentive_pool.balance,
            MicroSwal::new(20 * SWAL_UNIT)
        );
        assert_eq!(
            fx.chain.state.circulating_swal,
            MicroSwal::new(initial_circulating.get() - 80 * SWAL_UNIT)
        );

        let receipt = fx
            .chain
            .access_receipt(&dataset_id, &fx.alice.1)
            .expect("access receipt must exist");
        assert_eq!(receipt.dataset_id, dataset_id);
        assert_eq!(receipt.buyer, fx.alice.1);
        assert_eq!(receipt.purchased_at_height, BlockHeight::new(2));
        assert_eq!(receipt.content_hash, content_hash);

        // Duplicate purchase by same buyer MUST be rejected.
        let dup_buy = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.alice.0,
            Nonce::new(1),
            TxPayload::BuyDatasetAccess { dataset_id },
        );
        assert_eq!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_030, vec![dup_buy]),
            Err(SwalError::AlreadyPurchased)
        );

        // Verify JSON serialization of SwalState (including nested access_receipts).
        let json = serde_json::to_string(&fx.chain.state).unwrap();
        let roundtrip: SwalState = serde_json::from_str(&json).unwrap();
        assert_eq!(
            roundtrip.compute_state_root(),
            fx.chain.state.compute_state_root()
        );
        assert!(fx.chain.verify_chain().is_ok());
    }

    #[cfg(feature = "node")]
    mod node_tests {
        use std::fs::{self, OpenOptions};
        use std::io::Write;
        use std::pin::pin;
        use std::task::{Context, Poll, Waker};
        use std::time::{SystemTime, UNIX_EPOCH};

        use super::*;

        fn block_on<F: Future>(fut: F) -> F::Output {
            let mut fut = pin!(fut);
            let mut cx = Context::from_waker(Waker::noop());
            loop {
                if let Poll::Ready(val) = fut.as_mut().poll(&mut cx) {
                    return val;
                }
            }
        }

        fn temp_dir(label: &str) -> std::path::PathBuf {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!("swal_chain_test_{label}_{nanos}"));
            fs::create_dir_all(&dir).unwrap();
            dir
        }

        #[test]
        fn test_storage_wal_corruption_quarantine_recovery_and_read_only_fallback() {
            let fx = setup_fixture();
            let dir = temp_dir("storage_recovery");
            let storage = WalFileStorage::open(&dir, 1).unwrap();
            let transport = ResilientTransport::new(
                EdgeMeshChannel::new(true),
                WsRelayChannel::new(vec![("wss://relay-1.swal.net".into(), true)], 100, 5_000),
                HttpBatchChannel::new(true),
                OfflineTxQueue::in_memory(),
            );

            let mut node = block_on(SwalNode::init(fx.chain, storage, transport, 5_000)).unwrap();

            let tx1 = UnverifiedTx::sign_ed25519(
                CHAIN_ID,
                &fx.alice.0,
                Nonce::new(0),
                TxPayload::TransferSwal {
                    to: fx.bob.1,
                    amount: MicroSwal::new(50 * SWAL_UNIT),
                },
            );
            block_on(node.commit_block(&fx.auth1.0, 1_700_000_010, vec![tx1])).unwrap();

            let tx2 = UnverifiedTx::sign_ed25519(
                CHAIN_ID,
                &fx.alice.0,
                Nonce::new(1),
                TxPayload::TransferSwal {
                    to: fx.bob.1,
                    amount: MicroSwal::new(25 * SWAL_UNIT),
                },
            );
            block_on(node.commit_block(&fx.auth2.0, 1_700_000_020, vec![tx2])).unwrap();

            let mut forged = node.chain.blocks[2].clone();
            forged.header.height = BlockHeight::new(3);
            forged.header.prev_hash = node.chain.blocks[2].hash;
            forged.hash = forged.header.hash();
            let bad_entry = crate::storage::WalEntry::new(forged).unwrap();
            let mut wal_file = OpenOptions::new()
                .append(true)
                .open(node.storage.wal_path())
                .unwrap();
            writeln!(wal_file, "{}", serde_json::to_string(&bad_entry).unwrap()).unwrap();
            wal_file.sync_all().unwrap();

            let mut recovered_storage = WalFileStorage::open(&dir, 1).unwrap();
            let (recovered_chain, report) = recovered_storage
                .recover_chain(node.chain.genesis_state().clone())
                .unwrap();

            assert_eq!(report.recovered_height, BlockHeight::new(2));
            assert_eq!(report.quarantined_blocks, vec![BlockHeight::new(3)]);
            assert!(recovered_chain.verify_chain().is_ok());

            node.storage.enter_read_only();
            assert_eq!(node.health_report().mode, NodeMode::DegradedStorage);
            assert_eq!(
                block_on(node.commit_block(&fx.auth1.0, 1_700_000_030, vec![])),
                Err(SwalError::StorageReadOnly)
            );
            assert!(node.chain.verify_chain().is_ok());

            let _ = fs::remove_dir_all(&dir);
        }

        #[test]
        fn test_transport_fallback_chain_and_idempotent_offline_drain() {
            let fx = setup_fixture();
            let dir = temp_dir("offline_queue");
            let queue_path = dir.join("offline_queue.json");
            let queue = OfflineTxQueue::open_persistent(&queue_path, CHAIN_ID).unwrap();

            let mut transport = ResilientTransport::new(
                EdgeMeshChannel::new(false),
                WsRelayChannel::new(vec![("wss://relay-1.swal.net".into(), true)], 100, 5_000),
                HttpBatchChannel::new(true),
                queue,
            );

            let tx_relay = UnverifiedTx::sign_ed25519(
                CHAIN_ID,
                &fx.bob.0,
                Nonce::new(0),
                TxPayload::AttestEvent {
                    app: AppSource::Fize,
                    batch_hash: sha256_domain(b"BATCH", &[b"fize-001"]),
                    record_count: 15,
                    event_timestamp: 1_700_000_010,
                },
            );
            let tier1 = block_on(transport.broadcast_tx(CHAIN_ID, tx_relay)).unwrap();
            assert_eq!(tier1, TransportKind::FallbackWsRelay);
            assert_eq!(transport.ws_relay.sent_txs.len(), 1);

            transport.ws_relay.endpoints[0].1 = false;
            transport.http_rpc.online = false;

            let shared_batch = sha256_domain(b"BATCH", &[b"garag-offline-001"]);
            let tx_off_a = UnverifiedTx::sign_ed25519(
                CHAIN_ID,
                &fx.bob.0,
                Nonce::new(1),
                TxPayload::AttestEvent {
                    app: AppSource::GaraG,
                    batch_hash: shared_batch,
                    record_count: 8,
                    event_timestamp: 1_700_000_020,
                },
            );
            let tx_off_dup = UnverifiedTx::sign_ed25519(
                CHAIN_ID,
                &fx.bob.0,
                Nonce::new(2),
                TxPayload::AttestEvent {
                    app: AppSource::GaraG,
                    batch_hash: shared_batch,
                    record_count: 8,
                    event_timestamp: 1_700_000_021,
                },
            );

            assert_eq!(
                block_on(transport.broadcast_tx(CHAIN_ID, tx_off_a)).unwrap(),
                TransportKind::OfflineQueue
            );
            assert_eq!(
                block_on(transport.broadcast_tx(CHAIN_ID, tx_off_dup)).unwrap(),
                TransportKind::OfflineQueue
            );
            assert_eq!(transport.offline_queue().len(), 1);

            transport.primary.online = true;
            let drained = block_on(transport.drain_offline_queue(CHAIN_ID)).unwrap();
            assert_eq!(drained, 1);
            assert!(transport.offline_queue().is_empty());
            assert_eq!(transport.primary.sent_txs.len(), 1);

            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn test_governance_replay_and_expiry_rejected_for_all_six_variants() {
        let mut fx = setup_fixture();
        let attacker = keypair(77);
        let new_op = keypair(78);
        let new_hp = keypair(79);
        let new_auth4 = keypair(80);

        // Advance to height 2 so expires_at_height = 1 is strictly expired for every variant.
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_010, vec![])
            .unwrap();
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_020, vec![])
            .unwrap();
        assert_eq!(fx.chain.height(), BlockHeight::new(2));

        let expired_h = BlockHeight::new(1);
        let valid_h = BlockHeight::new(50);

        // Helper to sign with auth1 + auth2
        let sign_2of3 = |msg: &[u8]| {
            vec![
                GovernanceApproval::sign_ed25519(&fx.auth1.0, msg),
                GovernanceApproval::sign_ed25519(&fx.auth2.0, msg),
            ]
        };

        // 1) RegisterOperator: expired rejected, valid accepted, attacker replay rejected.
        let op_exp_msg = governance_action_message(
            CHAIN_ID,
            b"REGISTER_OPERATOR",
            1,
            expired_h,
            &[new_op.1.as_bytes()],
        );
        let op_exp_tx = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.auth1.0,
            Nonce::new(0),
            TxPayload::RegisterOperator {
                operator: new_op.1,
                governance_nonce: 1,
                expires_at_height: expired_h,
                approvals: sign_2of3(&op_exp_msg),
            },
        );
        assert_eq!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_030, vec![op_exp_tx]),
            Err(SwalError::GovernanceActionExpired {
                expires_at: 1,
                current: 3,
            })
        );

        let op_msg = governance_action_message(
            CHAIN_ID,
            b"REGISTER_OPERATOR",
            10,
            valid_h,
            &[new_op.1.as_bytes()],
        );
        let op_payload = TxPayload::RegisterOperator {
            operator: new_op.1,
            governance_nonce: 10,
            expires_at_height: valid_h,
            approvals: sign_2of3(&op_msg),
        };
        let op_tx =
            UnverifiedTx::sign_ed25519(CHAIN_ID, &fx.auth1.0, Nonce::new(0), op_payload.clone());
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_030, vec![op_tx])
            .unwrap();
        assert!(fx.chain.account(&new_op.1).is_verified_operator);

        let op_replay =
            UnverifiedTx::sign_ed25519(CHAIN_ID, &attacker.0, Nonce::new(0), op_payload);
        assert!(matches!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_031, vec![op_replay]),
            Err(SwalError::GovernanceActionAlreadyExecuted { .. })
        ));

        // Tampering with governance_nonce or expires_at_height invalidates multisig.
        let op_tampered = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &attacker.0,
            Nonce::new(0),
            TxPayload::RegisterOperator {
                operator: new_op.1,
                governance_nonce: 999,
                expires_at_height: valid_h,
                approvals: sign_2of3(&op_msg),
            },
        );
        assert_eq!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_032, vec![op_tampered]),
            Err(SwalError::InsufficientMultisigApprovals {
                valid: 0,
                required: 2,
            })
        );

        // 2) RegisterHoneypot: expired rejected, valid accepted, attacker replay rejected.
        let hp_exp_msg = governance_action_message(
            CHAIN_ID,
            b"REGISTER_HONEYPOT",
            2,
            expired_h,
            &[new_hp.1.as_bytes()],
        );
        let hp_exp_tx = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.auth1.0,
            Nonce::new(1),
            TxPayload::RegisterHoneypot {
                honeypot: new_hp.1,
                governance_nonce: 2,
                expires_at_height: expired_h,
                approvals: sign_2of3(&hp_exp_msg),
            },
        );
        assert!(matches!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_040, vec![hp_exp_tx]),
            Err(SwalError::GovernanceActionExpired { expires_at: 1, .. })
        ));

        let hp_msg = governance_action_message(
            CHAIN_ID,
            b"REGISTER_HONEYPOT",
            20,
            valid_h,
            &[new_hp.1.as_bytes()],
        );
        let hp_payload = TxPayload::RegisterHoneypot {
            honeypot: new_hp.1,
            governance_nonce: 20,
            expires_at_height: valid_h,
            approvals: sign_2of3(&hp_msg),
        };
        let hp_tx =
            UnverifiedTx::sign_ed25519(CHAIN_ID, &fx.auth1.0, Nonce::new(1), hp_payload.clone());
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_040, vec![hp_tx])
            .unwrap();
        assert!(fx.chain.state.honeypot_accounts.contains(&new_hp.1));

        let hp_replay =
            UnverifiedTx::sign_ed25519(CHAIN_ID, &attacker.0, Nonce::new(0), hp_payload);
        assert!(matches!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_041, vec![hp_replay]),
            Err(SwalError::GovernanceActionAlreadyExecuted { .. })
        ));

        // 3) CreditVerifiedWork: expired rejected, valid accepted, attacker replay rejected.
        let work_proof = sha256_domain(b"WORK_REPLAY", &[b"proof-1"]);
        let delta = BasisPoints::new(200).unwrap();
        let zero_reward = MicroSwal::ZERO;
        let cw_exp_msg = governance_action_message(
            CHAIN_ID,
            b"CREDIT_VERIFIED_WORK",
            3,
            expired_h,
            &[
                fx.alice.1.as_bytes(),
                &delta.get().to_le_bytes(),
                &zero_reward.get().to_le_bytes(),
                work_proof.as_bytes(),
            ],
        );
        let cw_exp_tx = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.auth1.0,
            Nonce::new(2),
            TxPayload::CreditVerifiedWork {
                target: fx.alice.1,
                karma_delta: delta,
                base_reward_swal: zero_reward,
                work_proof_hash: work_proof,
                governance_nonce: 3,
                expires_at_height: expired_h,
                approvals: sign_2of3(&cw_exp_msg),
            },
        );
        assert!(matches!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_050, vec![cw_exp_tx]),
            Err(SwalError::GovernanceActionExpired { expires_at: 1, .. })
        ));

        let cw_msg = governance_action_message(
            CHAIN_ID,
            b"CREDIT_VERIFIED_WORK",
            30,
            valid_h,
            &[
                fx.alice.1.as_bytes(),
                &delta.get().to_le_bytes(),
                &zero_reward.get().to_le_bytes(),
                work_proof.as_bytes(),
            ],
        );
        let cw_payload = TxPayload::CreditVerifiedWork {
            target: fx.alice.1,
            karma_delta: delta,
            base_reward_swal: zero_reward,
            work_proof_hash: work_proof,
            governance_nonce: 30,
            expires_at_height: valid_h,
            approvals: sign_2of3(&cw_msg),
        };
        let cw_tx =
            UnverifiedTx::sign_ed25519(CHAIN_ID, &fx.auth1.0, Nonce::new(2), cw_payload.clone());
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_050, vec![cw_tx])
            .unwrap();
        let alice_karma_after = fx.chain.account(&fx.alice.1).karma;
        assert_eq!(alice_karma_after.get(), 700);

        let cw_replay =
            UnverifiedTx::sign_ed25519(CHAIN_ID, &attacker.0, Nonce::new(0), cw_payload);
        assert!(matches!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_051, vec![cw_replay]),
            Err(SwalError::GovernanceActionAlreadyExecuted { .. })
        ));
        assert_eq!(fx.chain.account(&fx.alice.1).karma, alice_karma_after);

        // 4) SlashKarma: expired rejected, valid accepted, attacker replay rejected.
        let fraud_proof = sha256_domain(b"FRAUD_REPLAY", &[b"fraud-1"]);
        let sl_exp_msg = governance_action_message(
            CHAIN_ID,
            b"SLASH_KARMA",
            4,
            expired_h,
            &[fx.bob.1.as_bytes(), fraud_proof.as_bytes()],
        );
        let sl_exp_tx = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.auth1.0,
            Nonce::new(3),
            TxPayload::SlashKarma {
                target: fx.bob.1,
                fraud_proof_hash: fraud_proof,
                governance_nonce: 4,
                expires_at_height: expired_h,
                approvals: sign_2of3(&sl_exp_msg),
            },
        );
        assert!(matches!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_060, vec![sl_exp_tx]),
            Err(SwalError::GovernanceActionExpired { expires_at: 1, .. })
        ));

        let sl_msg = governance_action_message(
            CHAIN_ID,
            b"SLASH_KARMA",
            40,
            valid_h,
            &[fx.bob.1.as_bytes(), fraud_proof.as_bytes()],
        );
        let sl_payload = TxPayload::SlashKarma {
            target: fx.bob.1,
            fraud_proof_hash: fraud_proof,
            governance_nonce: 40,
            expires_at_height: valid_h,
            approvals: sign_2of3(&sl_msg),
        };
        let sl_tx =
            UnverifiedTx::sign_ed25519(CHAIN_ID, &fx.auth1.0, Nonce::new(3), sl_payload.clone());
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_060, vec![sl_tx])
            .unwrap();
        assert_eq!(fx.chain.account(&fx.bob.1).karma, BasisPoints::ZERO);

        let sl_replay =
            UnverifiedTx::sign_ed25519(CHAIN_ID, &attacker.0, Nonce::new(0), sl_payload);
        assert!(matches!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_061, vec![sl_replay]),
            Err(SwalError::GovernanceActionAlreadyExecuted { .. })
        ));

        // 5) SetPauseFlags: expired rejected, valid accepted, attacker replay rejected.
        let flags = PauseFlags {
            pause_amm: true,
            pause_attestations: false,
            pause_transfers: false,
            auto_resume_height: Some(BlockHeight::new(25)),
        };
        let mut f_bytes = Vec::new();
        flags.encode_canonical(&mut f_bytes);
        let pf_exp_msg =
            governance_action_message(CHAIN_ID, b"SET_PAUSE_FLAGS", 5, expired_h, &[&f_bytes]);
        let pf_exp_tx = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.auth1.0,
            Nonce::new(4),
            TxPayload::SetPauseFlags {
                flags,
                governance_nonce: 5,
                expires_at_height: expired_h,
                approvals: sign_2of3(&pf_exp_msg),
            },
        );
        assert!(matches!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_070, vec![pf_exp_tx]),
            Err(SwalError::GovernanceActionExpired { expires_at: 1, .. })
        ));

        let pf_msg =
            governance_action_message(CHAIN_ID, b"SET_PAUSE_FLAGS", 50, valid_h, &[&f_bytes]);
        let pf_payload = TxPayload::SetPauseFlags {
            flags,
            governance_nonce: 50,
            expires_at_height: valid_h,
            approvals: sign_2of3(&pf_msg),
        };
        let pf_tx =
            UnverifiedTx::sign_ed25519(CHAIN_ID, &fx.auth1.0, Nonce::new(4), pf_payload.clone());
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_070, vec![pf_tx])
            .unwrap();
        assert!(fx.chain.state.pause_flags.pause_amm);

        let pf_replay =
            UnverifiedTx::sign_ed25519(CHAIN_ID, &attacker.0, Nonce::new(0), pf_payload);
        assert!(matches!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_071, vec![pf_replay]),
            Err(SwalError::GovernanceActionAlreadyExecuted { .. })
        ));

        // 6) RotateAuthorities: expired rejected, valid accepted, attacker replay rejected.
        let new_members = vec![fx.auth1.1, fx.auth2.1, new_auth4.1];
        let new_threshold = 2u8;
        let mut rot_bytes = Vec::new();
        for m in &new_members {
            rot_bytes.extend_from_slice(m.as_bytes());
        }
        rot_bytes.push(new_threshold);

        let rot_exp_msg =
            governance_action_message(CHAIN_ID, b"ROTATE_AUTHORITIES", 6, expired_h, &[&rot_bytes]);
        let rot_exp_tx = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.auth1.0,
            Nonce::new(5),
            TxPayload::RotateAuthorities {
                new_members: new_members.clone(),
                new_threshold,
                governance_nonce: 6,
                expires_at_height: expired_h,
                approvals: sign_2of3(&rot_exp_msg),
            },
        );
        assert!(matches!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_080, vec![rot_exp_tx]),
            Err(SwalError::GovernanceActionExpired { expires_at: 1, .. })
        ));

        let rot_msg =
            governance_action_message(CHAIN_ID, b"ROTATE_AUTHORITIES", 60, valid_h, &[&rot_bytes]);
        let rot_payload = TxPayload::RotateAuthorities {
            new_members,
            new_threshold,
            governance_nonce: 60,
            expires_at_height: valid_h,
            approvals: sign_2of3(&rot_msg),
        };
        let rot_tx =
            UnverifiedTx::sign_ed25519(CHAIN_ID, &fx.auth1.0, Nonce::new(5), rot_payload.clone());
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_080, vec![rot_tx])
            .unwrap();
        assert!(fx.chain.state.authorities.contains(&new_auth4.1));
        assert!(!fx.chain.state.authorities.contains(&fx.auth3.1));

        let rot_replay =
            UnverifiedTx::sign_ed25519(CHAIN_ID, &attacker.0, Nonce::new(0), rot_payload);
        assert!(matches!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_081, vec![rot_replay]),
            Err(SwalError::GovernanceActionAlreadyExecuted { .. })
        ));

        assert!(fx.chain.verify_chain().is_ok());
    }

    #[test]
    fn test_credit_verified_work_deduplicates_work_proof_and_supports_concurrent_signing() {
        let mut fx = setup_fixture();
        let expires = BlockHeight::new(20);
        let delta = BasisPoints::new(100).unwrap();
        let zero_reward = MicroSwal::ZERO;

        // Authorities sign two independent proposals concurrently offline with non-sequential nonces.
        let proof_a = sha256_domain(b"WORK_CONCURRENT", &[b"alice-batch"]);
        let msg_a = governance_action_message(
            CHAIN_ID,
            b"CREDIT_VERIFIED_WORK",
            100,
            expires,
            &[
                fx.alice.1.as_bytes(),
                &delta.get().to_le_bytes(),
                &zero_reward.get().to_le_bytes(),
                proof_a.as_bytes(),
            ],
        );
        let tx_a = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.auth1.0,
            Nonce::new(0),
            TxPayload::CreditVerifiedWork {
                target: fx.alice.1,
                karma_delta: delta,
                base_reward_swal: zero_reward,
                work_proof_hash: proof_a,
                governance_nonce: 100,
                expires_at_height: expires,
                approvals: vec![
                    GovernanceApproval::sign_ed25519(&fx.auth1.0, &msg_a),
                    GovernanceApproval::sign_ed25519(&fx.auth2.0, &msg_a),
                ],
            },
        );

        let proof_b = sha256_domain(b"WORK_CONCURRENT", &[b"bob-batch"]);
        let msg_b = governance_action_message(
            CHAIN_ID,
            b"CREDIT_VERIFIED_WORK",
            50,
            expires,
            &[
                fx.bob.1.as_bytes(),
                &delta.get().to_le_bytes(),
                &zero_reward.get().to_le_bytes(),
                proof_b.as_bytes(),
            ],
        );
        let tx_b = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.auth2.0,
            Nonce::new(0),
            TxPayload::CreditVerifiedWork {
                target: fx.bob.1,
                karma_delta: delta,
                base_reward_swal: zero_reward,
                work_proof_hash: proof_b,
                governance_nonce: 50,
                expires_at_height: expires,
                approvals: vec![
                    GovernanceApproval::sign_ed25519(&fx.auth2.0, &msg_b),
                    GovernanceApproval::sign_ed25519(&fx.auth3.0, &msg_b),
                ],
            },
        );

        // Execute out-of-order (nonce 50 before nonce 100) in the same block.
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_010, vec![tx_b, tx_a])
            .unwrap();
        assert_eq!(fx.chain.account(&fx.alice.1).karma.get(), 600);
        assert_eq!(fx.chain.account(&fx.bob.1).karma.get(), 1_100);

        // Reusing proof_a with a fresh governance_nonce and different parameters MUST be rejected.
        let delta_alt = BasisPoints::new(50).unwrap();
        let msg_dup_proof = governance_action_message(
            CHAIN_ID,
            b"CREDIT_VERIFIED_WORK",
            200,
            expires,
            &[
                fx.bob.1.as_bytes(),
                &delta_alt.get().to_le_bytes(),
                &zero_reward.get().to_le_bytes(),
                proof_a.as_bytes(),
            ],
        );
        let tx_dup_proof = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.auth1.0,
            Nonce::new(1),
            TxPayload::CreditVerifiedWork {
                target: fx.bob.1,
                karma_delta: delta_alt,
                base_reward_swal: zero_reward,
                work_proof_hash: proof_a,
                governance_nonce: 200,
                expires_at_height: expires,
                approvals: vec![
                    GovernanceApproval::sign_ed25519(&fx.auth1.0, &msg_dup_proof),
                    GovernanceApproval::sign_ed25519(&fx.auth2.0, &msg_dup_proof),
                ],
            },
        );
        assert_eq!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_020, vec![tx_dup_proof]),
            Err(SwalError::WorkProofAlreadyConsumed {
                work_proof_hash: proof_a,
            })
        );
        assert_eq!(fx.chain.account(&fx.bob.1).karma.get(), 1_100);
        assert!(fx.chain.verify_chain().is_ok());
    }

    #[test]
    fn test_consumed_governance_actions_prune_only_after_expiry() {
        let mut fx = setup_fixture();
        let op1 = keypair(91);
        let op2 = keypair(92);
        let attacker = keypair(93);

        // Action 1 expires at height 2; executed at height 1.
        let exp1 = BlockHeight::new(2);
        let msg1 =
            governance_action_message(CHAIN_ID, b"REGISTER_OPERATOR", 1, exp1, &[op1.1.as_bytes()]);
        let payload1 = TxPayload::RegisterOperator {
            operator: op1.1,
            governance_nonce: 1,
            expires_at_height: exp1,
            approvals: vec![
                GovernanceApproval::sign_ed25519(&fx.auth1.0, &msg1),
                GovernanceApproval::sign_ed25519(&fx.auth2.0, &msg1),
            ],
        };
        let tx1 =
            UnverifiedTx::sign_ed25519(CHAIN_ID, &fx.auth1.0, Nonce::new(0), payload1.clone());
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_010, vec![tx1])
            .unwrap();
        assert_eq!(fx.chain.state.consumed_governance_actions.len(), 1);

        // At height 2 (== expires_at_height), replay is still blocked by consumed set (not pruned yet).
        let replay_at_2 =
            UnverifiedTx::sign_ed25519(CHAIN_ID, &attacker.0, Nonce::new(0), payload1.clone());
        assert!(matches!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_020, vec![replay_at_2]),
            Err(SwalError::GovernanceActionAlreadyExecuted { .. })
        ));
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_020, vec![])
            .unwrap();
        assert_eq!(fx.chain.height(), BlockHeight::new(2));

        // At height 3 (> expires_at_height = 2), executing action 2 prunes expired action 1.
        let exp2 = BlockHeight::new(10);
        let msg2 =
            governance_action_message(CHAIN_ID, b"REGISTER_OPERATOR", 2, exp2, &[op2.1.as_bytes()]);
        let tx2 = UnverifiedTx::sign_ed25519(
            CHAIN_ID,
            &fx.auth1.0,
            Nonce::new(1),
            TxPayload::RegisterOperator {
                operator: op2.1,
                governance_nonce: 2,
                expires_at_height: exp2,
                approvals: vec![
                    GovernanceApproval::sign_ed25519(&fx.auth1.0, &msg2),
                    GovernanceApproval::sign_ed25519(&fx.auth2.0, &msg2),
                ],
            },
        );
        fx.chain
            .produce_block(&fx.auth1.0, 1_700_000_030, vec![tx2])
            .unwrap();
        assert_eq!(fx.chain.state.consumed_governance_actions.len(), 1);

        // Replaying pruned action 1 at height 4 MUST still fail with GovernanceActionExpired.
        let replay_after_prune =
            UnverifiedTx::sign_ed25519(CHAIN_ID, &attacker.0, Nonce::new(0), payload1);
        assert_eq!(
            fx.chain
                .produce_block(&fx.auth1.0, 1_700_000_040, vec![replay_after_prune]),
            Err(SwalError::GovernanceActionExpired {
                expires_at: 2,
                current: 4,
            })
        );

        // Verify deterministic state root across full chain replay and JSON snapshot roundtrip.
        assert!(fx.chain.verify_chain().is_ok());
        let json = serde_json::to_string(&fx.chain.state).unwrap();
        let roundtrip: SwalState = serde_json::from_str(&json).unwrap();
        assert_eq!(
            roundtrip.compute_state_root(),
            fx.chain.state.compute_state_root()
        );
    }
}

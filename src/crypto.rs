use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Keypair, MlDsa65, Seed, SigningKey as MlDsaSigningKey,
    VerifyingKey as MlDsaVerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::amm::SwapDirection;
use crate::governance::{GovernanceApproval, PauseFlags};
use crate::types::{
    AccountId, BasisPoints, BlockHeight, ChainId, EMPTY_MERKLE_ROOT, Hash32, MicroSwal, MicroUsdc,
    Nonce, SwalError,
};

/// NIST FIPS 204 ML-DSA-65 public key size in bytes.
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
/// NIST FIPS 204 ML-DSA-65 signature size in bytes.
pub const ML_DSA_65_SIG_LEN: usize = 3309;
/// NIST FIPS 204 ML-DSA-65 seed size in bytes.
pub const ML_DSA_65_SEED_LEN: usize = 32;

mod sig64_serde {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(bytes: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        let v: Vec<u8> = Vec::<u8>::deserialize(d)?;
        v.try_into()
            .map_err(|bad: Vec<u8>| D::Error::invalid_length(bad.len(), &"64 bytes"))
    }
}

/// Injectable Post-Quantum signature verifier trait.
///
/// Compatible implementations must match (`ml-dsa = "=0.1.3"`):
/// - Algorithm: NIST FIPS 204 ML-DSA-65
/// - Public key: 1,952 bytes (`EncodedVerifyingKey<MlDsa65>`)
/// - Signature: 3,309 bytes (`EncodedSignature<MlDsa65>`)
/// - Context string: empty `&[]` (deterministic FIPS 204 signing)
pub trait PqVerifier: Send + Sync {
    fn verify_ml_dsa_65(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool;
}

/// Production FIPS 204 ML-DSA-65 verifier backed by RustCrypto `ml-dsa = "=0.1.3"`.
/// Compiles natively on Linux/macOS/Android/iOS and `wasm32-unknown-unknown` with zero C deps.
#[derive(Debug, Default, Clone, Copy)]
pub struct Fips204MlDsa65Verifier;

impl PqVerifier for Fips204MlDsa65Verifier {
    fn verify_ml_dsa_65(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        if public_key.len() != ML_DSA_65_PUBLIC_KEY_LEN || signature.len() != ML_DSA_65_SIG_LEN {
            return false;
        }
        std::panic::catch_unwind(|| {
            let Ok(enc_vk) = EncodedVerifyingKey::<MlDsa65>::try_from(public_key) else {
                return false;
            };
            let Ok(enc_sig) = EncodedSignature::<MlDsa65>::try_from(signature) else {
                return false;
            };
            let Some(sig) = ml_dsa::Signature::<MlDsa65>::decode(&enc_sig) else {
                return false;
            };
            let vk = MlDsaVerifyingKey::<MlDsa65>::decode(&enc_vk);
            vk.verify_with_context(message, &[], &sig)
        })
        .unwrap_or(false)
    }
}

/// Derives an ML-DSA-65 public key (1,952 bytes) deterministically from a 32-byte seed.
#[must_use]
pub fn ml_dsa_65_pubkey_from_seed(seed: &[u8; ML_DSA_65_SEED_LEN]) -> Vec<u8> {
    let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&Seed::from(*seed));
    sk.verifying_key().encode().to_vec()
}

/// Signs `message` deterministically with ML-DSA-65 (empty context `&[]`), returning 3,309 bytes.
pub fn ml_dsa_65_sign_from_seed(
    seed: &[u8; ML_DSA_65_SEED_LEN],
    message: &[u8],
) -> Result<Vec<u8>, SwalError> {
    let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&Seed::from(*seed));
    let sig = sk
        .expanded_key()
        .sign_deterministic(message, &[])
        .map_err(|_| SwalError::InvalidSignature)?;
    Ok(sig.encode().to_vec())
}

/// Versioned cryptographic signature envelope providing full Classical + Post-Quantum agility.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureSuite {
    /// Strict Ed25519 verification (rejects malleable & small-order signatures).
    Ed25519Strict {
        #[serde(with = "sig64_serde")]
        signature: [u8; 64],
    },
    /// Active hybrid envelope (Ed25519 + NIST FIPS 204 ML-DSA-65).
    HybridEd25519MlDsa65 {
        #[serde(with = "sig64_serde")]
        ed25519_sig: [u8; 64],
        ml_dsa_65_sig: Vec<u8>,
    },
}

impl SignatureSuite {
    /// Signs `msg` with strict Ed25519.
    #[must_use]
    pub fn sign_ed25519(signing_key: &SigningKey, msg: &[u8]) -> Self {
        Self::Ed25519Strict {
            signature: signing_key.sign(msg).to_bytes(),
        }
    }

    /// Signs `msg` with both Ed25519 and FIPS 204 ML-DSA-65 (hybrid post-quantum envelope).
    pub fn sign_hybrid_ed25519_ml_dsa_65(
        ed_signing_key: &SigningKey,
        ml_dsa_seed: &[u8; ML_DSA_65_SEED_LEN],
        msg: &[u8],
    ) -> Result<Self, SwalError> {
        let ed25519_sig = ed_signing_key.sign(msg).to_bytes();
        let ml_dsa_65_sig = ml_dsa_65_sign_from_seed(ml_dsa_seed, msg)?;
        Ok(Self::HybridEd25519MlDsa65 {
            ed25519_sig,
            ml_dsa_65_sig,
        })
    }

    /// Classical strict Ed25519 verification (for non-hybrid accounts/headers).
    pub fn verify_strict(&self, signer: &AccountId, msg: &[u8]) -> Result<(), SwalError> {
        self.verify_strict_with_pq(signer, None, msg, &Fips204MlDsa65Verifier)
    }

    /// Dual verification enforcing BOTH Ed25519 and ML-DSA-65 whenever the account
    /// has registered a hybrid PQ public key (prevents classical downgrade attacks).
    pub fn verify_strict_with_pq(
        &self,
        signer: &AccountId,
        pq_pubkey: Option<&[u8]>,
        msg: &[u8],
        pq_verifier: &dyn PqVerifier,
    ) -> Result<(), SwalError> {
        match (self, pq_pubkey) {
            (Self::Ed25519Strict { .. }, Some(_)) => Err(SwalError::HybridSignatureRequired),
            (Self::Ed25519Strict { signature }, None) => {
                let vk = VerifyingKey::from_bytes(signer.as_bytes())
                    .map_err(|_| SwalError::InvalidSignature)?;
                let sig = Signature::from_bytes(signature);
                vk.verify_strict(msg, &sig)
                    .map_err(|_| SwalError::InvalidSignature)
            }
            (
                Self::HybridEd25519MlDsa65 {
                    ed25519_sig,
                    ml_dsa_65_sig,
                },
                Some(pk),
            ) => {
                let vk = VerifyingKey::from_bytes(signer.as_bytes())
                    .map_err(|_| SwalError::InvalidSignature)?;
                let sig = Signature::from_bytes(ed25519_sig);
                vk.verify_strict(msg, &sig)
                    .map_err(|_| SwalError::InvalidSignature)?;
                if !pq_verifier.verify_ml_dsa_65(pk, msg, ml_dsa_65_sig) {
                    return Err(SwalError::InvalidSignature);
                }
                Ok(())
            }
            (Self::HybridEd25519MlDsa65 { .. }, None) => Err(SwalError::MissingPqPublicKey),
        }
    }

    pub fn encode_canonical(&self, out: &mut Vec<u8>) {
        match self {
            Self::Ed25519Strict { signature } => {
                out.push(0x01);
                out.extend_from_slice(signature);
            }
            Self::HybridEd25519MlDsa65 {
                ed25519_sig,
                ml_dsa_65_sig,
            } => {
                out.push(0x02);
                out.extend_from_slice(ed25519_sig);
                let len = u32::try_from(ml_dsa_65_sig.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(ml_dsa_65_sig);
            }
        }
    }
}

/// Computes a domain-separated SHA-256 digest.
#[must_use]
pub fn sha256_domain(domain: &[u8], parts: &[&[u8]]) -> Hash32 {
    let mut h = Sha256::new();
    h.update(domain);
    for p in parts {
        h.update(p);
    }
    Hash32(h.finalize().into())
}

/// Originating commercial application submitting an off-chain batch hash.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppSource {
    Fize,
    Shelf,
    GaraG,
    Custom(String),
}

impl AppSource {
    pub fn encode_canonical(&self, out: &mut Vec<u8>) {
        match self {
            Self::Fize => out.push(0),
            Self::Shelf => out.push(1),
            Self::GaraG => out.push(2),
            Self::Custom(name) => {
                out.push(3);
                let b = name.as_bytes();
                let len = u32::try_from(b.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(b);
            }
        }
    }
}

/// Scoped, time-bounded session delegation issued by `SWAL Vault` (StrongBox/TPM/Secure Enclave)
/// to an ephemeral PWA/agent key (`delegate`).
///
/// The master hardware key never leaves `SWAL Vault`; the delegate key is strictly restricted
/// to commercial `AttestEvent` operations for `allowed_app` and can NEVER execute `TransferSwal`
/// or `AmmSwap` on behalf of `delegator`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionDelegation {
    pub delegator: AccountId,
    pub delegate: AccountId,
    pub allowed_app: AppSource,
    pub max_karma_txs: u32,
    pub expires_at_height: BlockHeight,
    pub nonce: Nonce,
    pub signature: SignatureSuite,
}

impl SessionDelegation {
    #[must_use]
    pub fn signing_bytes(
        chain_id: ChainId,
        delegator: &AccountId,
        delegate: &AccountId,
        allowed_app: &AppSource,
        max_karma_txs: u32,
        expires_at_height: BlockHeight,
        nonce: Nonce,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(b"SWAL_DELEGATION_V4");
        buf.extend_from_slice(&chain_id.get().to_le_bytes());
        buf.extend_from_slice(delegator.as_bytes());
        buf.extend_from_slice(delegate.as_bytes());
        allowed_app.encode_canonical(&mut buf);
        buf.extend_from_slice(&max_karma_txs.to_le_bytes());
        buf.extend_from_slice(&expires_at_height.get().to_le_bytes());
        buf.extend_from_slice(&nonce.get().to_le_bytes());
        buf
    }

    #[must_use]
    pub fn sign_ed25519(
        chain_id: ChainId,
        delegator_key: &SigningKey,
        delegate: AccountId,
        allowed_app: AppSource,
        max_karma_txs: u32,
        expires_at_height: BlockHeight,
        nonce: Nonce,
    ) -> Self {
        let delegator = AccountId(delegator_key.verifying_key().to_bytes());
        let msg = Self::signing_bytes(
            chain_id,
            &delegator,
            &delegate,
            &allowed_app,
            max_karma_txs,
            expires_at_height,
            nonce,
        );
        let signature = SignatureSuite::sign_ed25519(delegator_key, &msg);
        Self {
            delegator,
            delegate,
            allowed_app,
            max_karma_txs,
            expires_at_height,
            nonce,
            signature,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_hybrid(
        chain_id: ChainId,
        delegator_ed_key: &SigningKey,
        delegator_ml_dsa_seed: &[u8; ML_DSA_65_SEED_LEN],
        delegate: AccountId,
        allowed_app: AppSource,
        max_karma_txs: u32,
        expires_at_height: BlockHeight,
        nonce: Nonce,
    ) -> Result<Self, SwalError> {
        let delegator = AccountId(delegator_ed_key.verifying_key().to_bytes());
        let msg = Self::signing_bytes(
            chain_id,
            &delegator,
            &delegate,
            &allowed_app,
            max_karma_txs,
            expires_at_height,
            nonce,
        );
        let signature = SignatureSuite::sign_hybrid_ed25519_ml_dsa_65(
            delegator_ed_key,
            delegator_ml_dsa_seed,
            &msg,
        )?;
        Ok(Self {
            delegator,
            delegate,
            allowed_app,
            max_karma_txs,
            expires_at_height,
            nonce,
            signature,
        })
    }

    /// Canonical SHA-256 identifier of this delegation certificate (used for revocation & quota tracking).
    #[must_use]
    pub fn delegation_id(&self, chain_id: ChainId) -> Hash32 {
        let preimage = Self::signing_bytes(
            chain_id,
            &self.delegator,
            &self.delegate,
            &self.allowed_app,
            self.max_karma_txs,
            self.expires_at_height,
            self.nonce,
        );
        sha256_domain(b"SWAL_DELEGATION_ID_V4", &[&preimage])
    }

    pub fn verify_signature(
        &self,
        chain_id: ChainId,
        delegator_pq_pubkey: Option<&[u8]>,
        pq_verifier: &dyn PqVerifier,
    ) -> Result<(), SwalError> {
        let msg = Self::signing_bytes(
            chain_id,
            &self.delegator,
            &self.delegate,
            &self.allowed_app,
            self.max_karma_txs,
            self.expires_at_height,
            self.nonce,
        );
        self.signature.verify_strict_with_pq(
            &self.delegator,
            delegator_pq_pubkey,
            &msg,
            pq_verifier,
        )
    }

    pub fn encode_canonical(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.delegator.as_bytes());
        out.extend_from_slice(self.delegate.as_bytes());
        self.allowed_app.encode_canonical(out);
        out.extend_from_slice(&self.max_karma_txs.to_le_bytes());
        out.extend_from_slice(&self.expires_at_height.get().to_le_bytes());
        out.extend_from_slice(&self.nonce.get().to_le_bytes());
        self.signature.encode_canonical(out);
    }
}

/// Transaction payload variants. No minting variant exists by design.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TxPayload {
    TransferSwal {
        to: AccountId,
        amount: MicroSwal,
    },
    TransferUsdc {
        to: AccountId,
        amount: MicroUsdc,
    },
    /// Always rejected: Karma is soulbound and non-transferable.
    TransferKarma {
        to: AccountId,
        amount: BasisPoints,
    },
    /// Registers an ML-DSA-65 public key (1,952 bytes) on the sender's account to enforce
    /// mandatory hybrid Ed25519+ML-DSA-65 signatures going forward.
    RegisterHybridKey {
        ml_dsa_65_pubkey: Vec<u8>,
    },
    /// Commercial event batch attestation (POS, fleets, kitchen tickets).
    /// Does NOT self-mint Karma (closes v0.1.0 Sybil vector).
    AttestEvent {
        app: AppSource,
        batch_hash: Hash32,
        record_count: u32,
        event_timestamp: u64,
    },
    /// Delegated attestation signed by an ephemeral PWA key (`delegate`) using a scoped
    /// `SessionDelegation` issued by `SWAL Vault` (`delegator`).
    DelegatedAttestEvent {
        delegation: SessionDelegation,
        app: AppSource,
        batch_hash: Hash32,
        record_count: u32,
        event_timestamp: u64,
    },
    /// Explicitly revokes an active `SessionDelegation` (Anti-TOCTOU, effective same block).
    RevokeDelegation {
        delegation_id: Hash32,
    },
    /// Registers a verified operator account via M-of-N multisig.
    RegisterOperator {
        operator: AccountId,
        governance_nonce: u64,
        expires_at_height: BlockHeight,
        approvals: Vec<GovernanceApproval>,
    },
    /// Registers a honeypot trap address via M-of-N multisig.
    RegisterHoneypot {
        honeypot: AccountId,
        governance_nonce: u64,
        expires_at_height: BlockHeight,
        approvals: Vec<GovernanceApproval>,
    },
    /// Credits Karma for verified useful work via M-of-N multisig (subject to epoch cap),
    /// and optionally releases a Karma-weighted `$SWAL` reward automatically from `IncentivePool`.
    CreditVerifiedWork {
        target: AccountId,
        karma_delta: BasisPoints,
        #[serde(default)]
        base_reward_swal: MicroSwal,
        work_proof_hash: Hash32,
        governance_nonce: u64,
        expires_at_height: BlockHeight,
        approvals: Vec<GovernanceApproval>,
    },
    /// Always rejected: `IncentivePool` is genesis-locked and cannot be manually withdrawn.
    WithdrawIncentivePool {
        to: AccountId,
        amount: MicroSwal,
    },
    /// Lists a sovereign off-chain dataset hosted in a `Xavier` sandbox (metadata only, zero PII).
    ListDataset {
        dataset_id: Hash32,
        content_hash: Hash32,
        price_swal: MicroSwal,
        resource_kind: String,
    },
    /// Purchases access to a listed `Xavier` dataset: 90% creator, 8% burn, 2% `IncentivePool`.
    BuyDatasetAccess {
        dataset_id: Hash32,
    },
    /// Slashes a fraudulent account's Karma to 0 via M-of-N multisig (atomically invalidates delegations).
    SlashKarma {
        target: AccountId,
        fraud_proof_hash: Hash32,
        governance_nonce: u64,
        expires_at_height: BlockHeight,
        approvals: Vec<GovernanceApproval>,
    },
    /// Rotates the M-of-N authority set via M-of-N multisig.
    RotateAuthorities {
        new_members: Vec<AccountId>,
        new_threshold: u8,
        governance_nonce: u64,
        expires_at_height: BlockHeight,
        approvals: Vec<GovernanceApproval>,
    },
    /// Updates subsystem circuit-breaker pause flags with mandatory auto-resume timelock.
    SetPauseFlags {
        flags: PauseFlags,
        governance_nonce: u64,
        expires_at_height: BlockHeight,
        approvals: Vec<GovernanceApproval>,
    },
    /// Deterministic swap on the internal `SWAL / USDC_BRIDGED` AMM.
    AmmSwap {
        direction: SwapDirection,
        amount_in: u128,
        min_amount_out: u128,
    },
    /// Requests bridged USDC withdrawal; queues `PendingBridgeSettlement` if L2 bridge is offline.
    RequestBridgeWithdraw {
        amount: MicroUsdc,
        destination_l2: String,
    },
}

impl TxPayload {
    /// Checks whether a `SessionDelegation` is permitted to authorize this payload type.
    /// Scoped strictly to `AttestEvent` / `DelegatedAttestEvent`; NEVER financial transfers or AMM swaps.
    pub fn ensure_delegation_scope(&self) -> Result<(), SwalError> {
        match self {
            Self::AttestEvent { .. } | Self::DelegatedAttestEvent { .. } => Ok(()),
            _ => Err(SwalError::DelegationScopeViolation {
                reason: "session delegations may only authorize commercial AttestEvent operations"
                    .into(),
            }),
        }
    }

    pub fn encode_canonical(&self, out: &mut Vec<u8>) {
        match self {
            Self::TransferSwal { to, amount } => {
                out.push(0x01);
                out.extend_from_slice(to.as_bytes());
                out.extend_from_slice(&amount.get().to_le_bytes());
            }
            Self::TransferUsdc { to, amount } => {
                out.push(0x02);
                out.extend_from_slice(to.as_bytes());
                out.extend_from_slice(&amount.get().to_le_bytes());
            }
            Self::TransferKarma { to, amount } => {
                out.push(0x03);
                out.extend_from_slice(to.as_bytes());
                out.extend_from_slice(&amount.get().to_le_bytes());
            }
            Self::AttestEvent {
                app,
                batch_hash,
                record_count,
                event_timestamp,
            } => {
                out.push(0x04);
                app.encode_canonical(out);
                out.extend_from_slice(batch_hash.as_bytes());
                out.extend_from_slice(&record_count.to_le_bytes());
                out.extend_from_slice(&event_timestamp.to_le_bytes());
            }
            Self::RegisterOperator {
                operator,
                governance_nonce,
                expires_at_height,
                approvals,
            } => {
                out.push(0x05);
                out.extend_from_slice(operator.as_bytes());
                out.extend_from_slice(&governance_nonce.to_le_bytes());
                out.extend_from_slice(&expires_at_height.get().to_le_bytes());
                encode_approvals(approvals, out);
            }
            Self::CreditVerifiedWork {
                target,
                karma_delta,
                base_reward_swal,
                work_proof_hash,
                governance_nonce,
                expires_at_height,
                approvals,
            } => {
                out.push(0x06);
                out.extend_from_slice(target.as_bytes());
                out.extend_from_slice(&karma_delta.get().to_le_bytes());
                out.extend_from_slice(&base_reward_swal.get().to_le_bytes());
                out.extend_from_slice(work_proof_hash.as_bytes());
                out.extend_from_slice(&governance_nonce.to_le_bytes());
                out.extend_from_slice(&expires_at_height.get().to_le_bytes());
                encode_approvals(approvals, out);
            }
            Self::SlashKarma {
                target,
                fraud_proof_hash,
                governance_nonce,
                expires_at_height,
                approvals,
            } => {
                out.push(0x07);
                out.extend_from_slice(target.as_bytes());
                out.extend_from_slice(fraud_proof_hash.as_bytes());
                out.extend_from_slice(&governance_nonce.to_le_bytes());
                out.extend_from_slice(&expires_at_height.get().to_le_bytes());
                encode_approvals(approvals, out);
            }
            Self::RotateAuthorities {
                new_members,
                new_threshold,
                governance_nonce,
                expires_at_height,
                approvals,
            } => {
                out.push(0x08);
                let len = u32::try_from(new_members.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&len.to_le_bytes());
                for m in new_members {
                    out.extend_from_slice(m.as_bytes());
                }
                out.push(*new_threshold);
                out.extend_from_slice(&governance_nonce.to_le_bytes());
                out.extend_from_slice(&expires_at_height.get().to_le_bytes());
                encode_approvals(approvals, out);
            }
            Self::SetPauseFlags {
                flags,
                governance_nonce,
                expires_at_height,
                approvals,
            } => {
                out.push(0x09);
                flags.encode_canonical(out);
                out.extend_from_slice(&governance_nonce.to_le_bytes());
                out.extend_from_slice(&expires_at_height.get().to_le_bytes());
                encode_approvals(approvals, out);
            }
            Self::AmmSwap {
                direction,
                amount_in,
                min_amount_out,
            } => {
                out.push(0x0A);
                out.push(match direction {
                    SwapDirection::SwalToUsdc => 0,
                    SwapDirection::UsdcToSwal => 1,
                });
                out.extend_from_slice(&amount_in.to_le_bytes());
                out.extend_from_slice(&min_amount_out.to_le_bytes());
            }
            Self::RequestBridgeWithdraw {
                amount,
                destination_l2,
            } => {
                out.push(0x0B);
                out.extend_from_slice(&amount.get().to_le_bytes());
                let b = destination_l2.as_bytes();
                let len = u32::try_from(b.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(b);
            }
            Self::RegisterHybridKey { ml_dsa_65_pubkey } => {
                out.push(0x0C);
                let len = u32::try_from(ml_dsa_65_pubkey.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(ml_dsa_65_pubkey);
            }
            Self::DelegatedAttestEvent {
                delegation,
                app,
                batch_hash,
                record_count,
                event_timestamp,
            } => {
                out.push(0x0D);
                delegation.encode_canonical(out);
                app.encode_canonical(out);
                out.extend_from_slice(batch_hash.as_bytes());
                out.extend_from_slice(&record_count.to_le_bytes());
                out.extend_from_slice(&event_timestamp.to_le_bytes());
            }
            Self::RevokeDelegation { delegation_id } => {
                out.push(0x0E);
                out.extend_from_slice(delegation_id.as_bytes());
            }
            Self::RegisterHoneypot {
                honeypot,
                governance_nonce,
                expires_at_height,
                approvals,
            } => {
                out.push(0x0F);
                out.extend_from_slice(honeypot.as_bytes());
                out.extend_from_slice(&governance_nonce.to_le_bytes());
                out.extend_from_slice(&expires_at_height.get().to_le_bytes());
                encode_approvals(approvals, out);
            }
            Self::WithdrawIncentivePool { to, amount } => {
                out.push(0x10);
                out.extend_from_slice(to.as_bytes());
                out.extend_from_slice(&amount.get().to_le_bytes());
            }
            Self::ListDataset {
                dataset_id,
                content_hash,
                price_swal,
                resource_kind,
            } => {
                out.push(0x11);
                out.extend_from_slice(dataset_id.as_bytes());
                out.extend_from_slice(content_hash.as_bytes());
                out.extend_from_slice(&price_swal.get().to_le_bytes());
                let b = resource_kind.as_bytes();
                let len = u32::try_from(b.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(b);
            }
            Self::BuyDatasetAccess { dataset_id } => {
                out.push(0x12);
                out.extend_from_slice(dataset_id.as_bytes());
            }
        }
    }

    /// Returns the `batch_hash` if this payload is an attestation (used for offline deduplication).
    #[must_use]
    pub const fn attestation_batch_hash(&self) -> Option<Hash32> {
        match self {
            Self::AttestEvent { batch_hash, .. }
            | Self::DelegatedAttestEvent { batch_hash, .. } => Some(*batch_hash),
            _ => None,
        }
    }
}

fn encode_approvals(approvals: &[GovernanceApproval], out: &mut Vec<u8>) {
    let len = u32::try_from(approvals.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_le_bytes());
    for a in approvals {
        out.extend_from_slice(a.signer.as_bytes());
        a.signature.encode_canonical(out);
    }
}

/// Wire-format transaction whose signature has NOT yet been verified.
/// Cannot be passed directly to `SwalState::apply_tx` (enforced by Typestate).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnverifiedTx {
    pub sender: AccountId,
    pub nonce: Nonce,
    pub payload: TxPayload,
    pub signature: SignatureSuite,
}

impl UnverifiedTx {
    #[must_use]
    pub fn signing_bytes(
        chain_id: ChainId,
        sender: &AccountId,
        nonce: Nonce,
        payload: &TxPayload,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(b"SWAL_TX_V2");
        buf.extend_from_slice(&chain_id.get().to_le_bytes());
        buf.extend_from_slice(sender.as_bytes());
        buf.extend_from_slice(&nonce.get().to_le_bytes());
        payload.encode_canonical(&mut buf);
        buf
    }

    /// Creates and signs a transaction with Ed25519.
    #[must_use]
    pub fn sign_ed25519(
        chain_id: ChainId,
        signing_key: &SigningKey,
        nonce: Nonce,
        payload: TxPayload,
    ) -> Self {
        let sender = AccountId(signing_key.verifying_key().to_bytes());
        let msg = Self::signing_bytes(chain_id, &sender, nonce, &payload);
        let signature = SignatureSuite::sign_ed25519(signing_key, &msg);
        Self {
            sender,
            nonce,
            payload,
            signature,
        }
    }

    /// Creates and signs a transaction with hybrid Ed25519 + ML-DSA-65.
    pub fn sign_hybrid(
        chain_id: ChainId,
        ed_signing_key: &SigningKey,
        ml_dsa_seed: &[u8; ML_DSA_65_SEED_LEN],
        nonce: Nonce,
        payload: TxPayload,
    ) -> Result<Self, SwalError> {
        let sender = AccountId(ed_signing_key.verifying_key().to_bytes());
        let msg = Self::signing_bytes(chain_id, &sender, nonce, &payload);
        let signature =
            SignatureSuite::sign_hybrid_ed25519_ml_dsa_65(ed_signing_key, ml_dsa_seed, &msg)?;
        Ok(Self {
            sender,
            nonce,
            payload,
            signature,
        })
    }

    /// Canonical SHA-256 transaction hash including signature envelope.
    #[must_use]
    pub fn tx_hash(&self, chain_id: ChainId) -> Hash32 {
        let mut h = Sha256::new();
        h.update(b"SWAL_TX_HASH_V2");
        h.update(Self::signing_bytes(
            chain_id,
            &self.sender,
            self.nonce,
            &self.payload,
        ));
        let mut sig_buf = Vec::new();
        self.signature.encode_canonical(&mut sig_buf);
        h.update(&sig_buf);
        Hash32(h.finalize().into())
    }

    /// Typestate transition: `UnverifiedTx -> VerifiedTx` (classical Ed25519 path).
    pub fn verify(self, chain_id: ChainId) -> Result<VerifiedTx, SwalError> {
        self.verify_with_pq(chain_id, None, &Fips204MlDsa65Verifier)
    }

    /// Typestate transition: `UnverifiedTx -> VerifiedTx` with optional hybrid PQ verification.
    pub fn verify_with_pq(
        self,
        chain_id: ChainId,
        pq_pubkey: Option<&[u8]>,
        pq_verifier: &dyn PqVerifier,
    ) -> Result<VerifiedTx, SwalError> {
        let msg = Self::signing_bytes(chain_id, &self.sender, self.nonce, &self.payload);
        self.signature
            .verify_strict_with_pq(&self.sender, pq_pubkey, &msg, pq_verifier)?;
        let tx_hash = self.tx_hash(chain_id);
        Ok(VerifiedTx {
            inner: self,
            tx_hash,
        })
    }
}

/// Cryptographically verified transaction (Typestate proof).
/// Private fields prevent construction without calling `UnverifiedTx::verify*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTx {
    inner: UnverifiedTx,
    tx_hash: Hash32,
}

impl VerifiedTx {
    #[must_use]
    pub const fn sender(&self) -> AccountId {
        self.inner.sender
    }

    #[must_use]
    pub const fn nonce(&self) -> Nonce {
        self.inner.nonce
    }

    #[must_use]
    pub const fn payload(&self) -> &TxPayload {
        &self.inner.payload
    }

    #[must_use]
    pub const fn tx_hash(&self) -> Hash32 {
        self.tx_hash
    }

    #[must_use]
    pub const fn as_unverified(&self) -> &UnverifiedTx {
        &self.inner
    }

    #[must_use]
    pub fn into_unverified(self) -> UnverifiedTx {
        self.inner
    }
}

/// Computes a domain-separated SHA-256 Merkle root over transactions using checked/iterator math.
#[must_use]
pub fn compute_merkle_root(chain_id: ChainId, txs: &[UnverifiedTx]) -> Hash32 {
    if txs.is_empty() {
        return *EMPTY_MERKLE_ROOT;
    }

    let mut level: Vec<Hash32> = txs
        .iter()
        .map(|tx| sha256_domain(&[0x00u8], &[tx.tx_hash(chain_id).as_bytes()]))
        .collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let Some(&left) = pair.first() else {
                continue;
            };
            let right = pair.get(1).copied().unwrap_or(left);
            next.push(sha256_domain(
                &[0x01u8],
                &[left.as_bytes(), right.as_bytes()],
            ));
        }
        level = next;
    }

    level.first().copied().unwrap_or(*EMPTY_MERKLE_ROOT)
}

/// Builds domain-separated signing bytes for governance multisig actions,
/// binding `governance_nonce` (unique per-action replay salt) and `expires_at_height`.
#[must_use]
pub fn governance_action_message(
    chain_id: ChainId,
    action_tag: &[u8],
    governance_nonce: u64,
    expires_at_height: BlockHeight,
    fields: &[&[u8]],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(144);
    buf.extend_from_slice(b"SWAL_GOV_V3");
    buf.extend_from_slice(&chain_id.get().to_le_bytes());
    buf.extend_from_slice(&governance_nonce.to_le_bytes());
    buf.extend_from_slice(&expires_at_height.get().to_le_bytes());
    buf.extend_from_slice(action_tag);
    for f in fields {
        buf.extend_from_slice(f);
    }
    buf
}

/// Helper to build domain-separated signing bytes for `BlockHeader`.
#[must_use]
pub fn block_header_signing_bytes(
    chain_id: ChainId,
    height: BlockHeight,
    prev_hash: Hash32,
    state_root: Hash32,
    tx_merkle_root: Hash32,
    timestamp: u64,
    proposer: AccountId,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(160);
    buf.extend_from_slice(b"SWAL_BLOCK_HDR_V2");
    buf.extend_from_slice(&chain_id.get().to_le_bytes());
    buf.extend_from_slice(&height.get().to_le_bytes());
    buf.extend_from_slice(prev_hash.as_bytes());
    buf.extend_from_slice(state_root.as_bytes());
    buf.extend_from_slice(tx_merkle_root.as_bytes());
    buf.extend_from_slice(&timestamp.to_le_bytes());
    buf.extend_from_slice(proposer.as_bytes());
    buf
}

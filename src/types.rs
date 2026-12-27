use std::fmt;
use std::str::FromStr;
use std::sync::LazyLock;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// 1 SWAL = 10^6 micro-SWAL (6 decimals).
pub const SWAL_UNIT: u128 = 1_000_000;
/// Fixed maximum supply: 1,000,000,000 SWAL in micro-SWAL.
pub const SUPPLY_CAP: u128 = 1_000_000_000_000_000;

/// Maximum basis points (10_000 = 100.00%).
pub const MAX_BPS: u64 = 10_000;
/// Basis points denominator as `u128`.
pub const BPS_DENOM: u128 = 10_000;
/// Minimum Karma required for zero-fee commercial attestations (1_000 = 10.00).
pub const ZERO_FEE_KARMA_THRESHOLD: u64 = 1_000;
/// Fee burned in micro-SWAL for commercial attestation when Karma < threshold (1 SWAL).
pub const ATTESTATION_FEE_SWAL: u128 = SWAL_UNIT;

/// Default epoch length in blocks for per-epoch Karma cap enforcement.
pub const DEFAULT_EPOCH_BLOCKS: u64 = 100;
/// Default maximum Karma (bps) any account may earn within a single epoch.
pub const DEFAULT_MAX_KARMA_PER_EPOCH: u64 = 500;
/// Default maximum `$SWAL` (in micro-SWAL) released from `IncentivePool` per epoch (100,000 SWAL).
pub const DEFAULT_MAX_INCENTIVE_PER_EPOCH: u128 = 100_000_000_000;

/// AMM total swap fee in basis points (30 bps = 0.30%).
pub const AMM_TOTAL_FEE_BPS: u128 = 30;
/// Half of the AMM fee in basis points (15 bps = 0.15%).
pub const AMM_HALF_FEE_BPS: u128 = 15;
/// Default per-block maximum price impact circuit breaker (1_000 bps = 10.00%).
pub const DEFAULT_MAX_PRICE_IMPACT_BPS: u64 = 1_000;

const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";

/// Encodes a 32-byte array as a 64-character lowercase hexadecimal string without external crates.
#[must_use]
pub fn encode_hex_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for &b in bytes {
        let hi = usize::from(b.wrapping_shr(4));
        let lo = usize::from(b & 0x0F);
        if let Some(&c) = HEX_CHARS.get(hi) {
            out.push(char::from(c));
        }
        if let Some(&c) = HEX_CHARS.get(lo) {
            out.push(char::from(c));
        }
    }
    out
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => b.checked_sub(b'0'),
        b'a'..=b'f' => b.checked_sub(b'a').and_then(|v| v.checked_add(10)),
        _ => None,
    }
}

/// Decodes a strict 64-character lowercase hexadecimal string (`[0-9a-f]{64}`) into `[u8; 32]`.
pub fn decode_hex_32(s: &str) -> Result<[u8; 32], SwalError> {
    let raw = s.as_bytes();
    if raw.len() != 64 {
        return Err(SwalError::InvalidHexEncoding {
            reason: format!("expected 64 lowercase hex characters, got {}", raw.len()),
        });
    }
    let mut out = [0u8; 32];
    let (pairs, _) = raw.as_chunks::<2>();
    for (dst, &[hi_c, lo_c]) in out.iter_mut().zip(pairs) {
        let Some(hi) = decode_hex_nibble(hi_c) else {
            return Err(SwalError::InvalidHexEncoding {
                reason: "invalid hex character (expected lowercase 0-9 or a-f)".into(),
            });
        };
        let Some(lo) = decode_hex_nibble(lo_c) else {
            return Err(SwalError::InvalidHexEncoding {
                reason: "invalid hex character (expected lowercase 0-9 or a-f)".into(),
            });
        };
        *dst = hi.wrapping_shl(4) | lo;
    }
    Ok(out)
}

/// Cached empty-block Merkle root computed once via `LazyLock`.
pub static EMPTY_MERKLE_ROOT: LazyLock<Hash32> = LazyLock::new(|| {
    let mut h = Sha256::new();
    h.update(b"SWAL_EMPTY_MERKLE_V2");
    Hash32(h.finalize().into())
});

/// 32-byte Ed25519 public key identifying an account on SWAL Network.
/// Serializes as a 64-char lowercase hex string so it works natively as JSON `BTreeMap` keys.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AccountId(pub [u8; 32]);

impl AccountId {
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex_32(&self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self, SwalError> {
        decode_hex_32(s).map(Self)
    }
}

impl From<[u8; 32]> for AccountId {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for AccountId {
    type Err = SwalError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl Serialize for AccountId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for AccountId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

/// 32-byte SHA-256 digest.
/// Serializes as a 64-char lowercase hex string so it works natively as JSON `BTreeMap` keys.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hash32(pub [u8; 32]);

impl Hash32 {
    pub const ZERO: Self = Self([0u8; 32]);

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex_32(&self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self, SwalError> {
        decode_hex_32(s).map(Self)
    }
}

impl From<[u8; 32]> for Hash32 {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl fmt::Display for Hash32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for Hash32 {
    type Err = SwalError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl Serialize for Hash32 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Hash32 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

/// Fungible `$SWAL` amount in micro-SWAL (`10^-6 SWAL`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct MicroSwal(u128);

impl MicroSwal {
    pub const ZERO: Self = Self(0);

    #[must_use]
    pub const fn new(raw: u128) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn get(self) -> u128 {
        self.0
    }

    pub fn checked_add(self, rhs: Self) -> Result<Self, SwalError> {
        self.0
            .checked_add(rhs.0)
            .map(Self)
            .ok_or(SwalError::ArithmeticOverflow)
    }

    pub fn checked_sub(self, rhs: Self) -> Result<Self, SwalError> {
        self.0
            .checked_sub(rhs.0)
            .map(Self)
            .ok_or(SwalError::ArithmeticOverflow)
    }

    #[must_use]
    pub const fn saturating_sub(self, rhs: Self) -> Self {
        Self(self.0.saturating_sub(rhs.0))
    }
}

/// Bridged USDC amount in micro-USDC (`10^-6 USDC`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct MicroUsdc(u128);

impl MicroUsdc {
    pub const ZERO: Self = Self(0);

    #[must_use]
    pub const fn new(raw: u128) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn get(self) -> u128 {
        self.0
    }

    pub fn checked_add(self, rhs: Self) -> Result<Self, SwalError> {
        self.0
            .checked_add(rhs.0)
            .map(Self)
            .ok_or(SwalError::ArithmeticOverflow)
    }

    pub fn checked_sub(self, rhs: Self) -> Result<Self, SwalError> {
        self.0
            .checked_sub(rhs.0)
            .map(Self)
            .ok_or(SwalError::ArithmeticOverflow)
    }
}

/// Validated basis points bounded strictly to `0..=10_000`.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(try_from = "u64", into = "u64")]
pub struct BasisPoints(u64);

impl BasisPoints {
    pub const ZERO: Self = Self(0);
    pub const MAX: Self = Self(MAX_BPS);
    pub const ZERO_FEE_THRESHOLD: Self = Self(ZERO_FEE_KARMA_THRESHOLD);

    pub fn new(raw: u64) -> Result<Self, SwalError> {
        if raw > MAX_BPS {
            return Err(SwalError::BasisPointsOutOfRange {
                value: raw,
                max: MAX_BPS,
            });
        }
        Ok(Self(raw))
    }

    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    #[must_use]
    pub fn saturating_add_capped(self, delta: Self, cap: Self) -> Self {
        let sum = self.0.saturating_add(delta.0);
        Self(sum.min(cap.0).min(MAX_BPS))
    }
}

impl TryFrom<u64> for BasisPoints {
    type Error = SwalError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<BasisPoints> for u64 {
    fn from(value: BasisPoints) -> Self {
        value.0
    }
}

/// Monotonic block height.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct BlockHeight(u64);

impl BlockHeight {
    pub const ZERO: Self = Self(0);

    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    pub fn next(self) -> Result<Self, SwalError> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or(SwalError::ArithmeticOverflow)
    }
}

/// Domain-separating chain identifier.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct ChainId(u64);

impl ChainId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Strict per-account anti-replay transaction nonce.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Nonce(u64);

impl Nonce {
    pub const ZERO: Self = Self(0);

    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    pub fn next(self) -> Result<Self, SwalError> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or(SwalError::ArithmeticOverflow)
    }
}

#[non_exhaustive]
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SwalError {
    #[error("invalid cryptographic signature")]
    InvalidSignature,
    #[error("hybrid Ed25519+ML-DSA-65 signature required for this account")]
    HybridSignatureRequired,
    #[error("missing registered ML-DSA-65 public key for hybrid verification")]
    MissingPqPublicKey,
    #[error("invalid ML-DSA-65 public key length: expected {expected}, got {got}")]
    InvalidPqPublicKey { expected: usize, got: usize },
    #[error("unsupported signature suite: {0}")]
    UnsupportedSignatureSuite(String),
    #[error("invalid hex encoding: {reason}")]
    InvalidHexEncoding { reason: String },
    #[error("invalid nonce: expected {expected}, got {got}")]
    InvalidNonce { expected: u64, got: u64 },
    #[error("insufficient balance: needed {needed}, available {available}")]
    InsufficientBalance { needed: u128, available: u128 },
    #[error("tokens locked by vesting: needed {needed}, spendable {spendable}, locked {locked}")]
    VestingLocked {
        needed: u128,
        spendable: u128,
        locked: u128,
    },
    #[error("karma is soulbound and cannot be transferred")]
    KarmaNonTransferable,
    #[error("karma epoch cap exceeded: earned {earned}, requested {requested}, cap {cap}")]
    KarmaEpochCapExceeded {
        earned: u64,
        requested: u64,
        cap: u64,
    },
    #[error("incentive pool depleted: requested {requested}, available {available}")]
    IncentivePoolDepleted { requested: u128, available: u128 },
    #[error(
        "incentive pool epoch cap exceeded: released {released}, requested {requested}, cap {cap}"
    )]
    IncentiveEpochCapExceeded {
        released: u128,
        requested: u128,
        cap: u128,
    },
    #[error("incentive pool is protocol-locked and cannot be manually withdrawn or transferred")]
    IncentivePoolNonWithdrawable,
    #[error("dataset is already listed on-chain")]
    DatasetAlreadyListed,
    #[error("dataset content is already listed by another creator")]
    DatasetContentAlreadyListed,
    #[error("a creator cannot buy access to its own dataset")]
    SelfPurchase,
    #[error("dataset not found on-chain")]
    DatasetNotFound,
    #[error("buyer already holds an access receipt for this dataset")]
    AlreadyPurchased,
    #[error("invalid dataset resource_kind: {reason}")]
    InvalidResourceKind { reason: String },
    #[error("session delegation expired at height {expires_at}, current {current}")]
    DelegationExpired { expires_at: u64, current: u64 },
    #[error("session delegation scope violation: {reason}")]
    DelegationScopeViolation { reason: String },
    #[error("session delegation revoked or invalidated: {reason}")]
    DelegationRevoked { reason: String },
    #[error("session delegation quota exhausted: used {used}, max {max}")]
    DelegationQuotaExhausted { used: u32, max: u32 },
    #[error("honeypot trap triggered by {actor} touching {honeypot} (auto_slashed={auto_slashed})")]
    HoneypotTriggered {
        honeypot: AccountId,
        actor: AccountId,
        auto_slashed: bool,
    },
    #[error("basis points out of range: {value} > {max}")]
    BasisPointsOutOfRange { value: u64, max: u64 },
    #[error("unauthorized governance or proposer action")]
    Unauthorized,
    #[error("insufficient multisig approvals: valid {valid}, required {required}")]
    InsufficientMultisigApprovals { valid: usize, required: u8 },
    #[error("governance action already executed: {digest}")]
    GovernanceActionAlreadyExecuted { digest: Hash32 },
    #[error("governance action expired at height {expires_at}, current {current}")]
    GovernanceActionExpired { expires_at: u64, current: u64 },
    #[error("work proof hash already consumed: {work_proof_hash}")]
    WorkProofAlreadyConsumed { work_proof_hash: Hash32 },
    #[error("invalid authority set configuration: members {members}, threshold {threshold}")]
    InvalidAuthoritySet { members: usize, threshold: u8 },
    #[error("subsystem is currently paused: {subsystem}")]
    SubsystemPaused { subsystem: &'static str },
    #[error("duplicate attestation batch hash")]
    DuplicateAttestation,
    #[error("amount must be greater than zero")]
    ZeroAmount,
    #[error("arithmetic overflow")]
    ArithmeticOverflow,
    #[error("genesis supply cap exceeded: allocated {allocated}, cap {cap}")]
    SupplyCapExceeded { allocated: u128, cap: u128 },
    #[error("invalid vesting schedule: cliff {cliff_height}, end {end_height}")]
    InvalidVestingSchedule { cliff_height: u64, end_height: u64 },
    #[error("amm pool has zero liquidity")]
    EmptyPool,
    #[error("amm slippage exceeded: out {out}, min {min_out}")]
    SlippageExceeded { out: u128, min_out: u128 },
    #[error(
        "amm price impact circuit breaker tripped: impact {impact_bps} bps > max {max_bps} bps"
    )]
    PriceImpactCircuitBreaker { impact_bps: u64, max_bps: u64 },
    #[error("amm constant-product invariant violated")]
    InvariantViolation,
    #[error("non-monotonic block timestamp: prev {prev}, got {got}")]
    NonMonotonicTimestamp { prev: u64, got: u64 },
    #[error("chain integrity failure at height {height}: {reason}")]
    ChainCorruption { height: u64, reason: String },
    #[error("storage is in degraded read-only mode")]
    StorageReadOnly,
    #[error("storage I/O failure: {0}")]
    StorageIo(String),
    #[error("transport failure: {0}")]
    TransportError(String),
    #[error("offline tx queue full")]
    OfflineQueueFull,
}

/// Checked ceiling division for `u128` that never overflows `num + den - 1`
/// and avoids unchecked arithmetic operators.
#[inline]
pub fn checked_ceil_div_u128(num: u128, den: u128) -> Result<u128, SwalError> {
    if den == 0 {
        return Err(SwalError::ArithmeticOverflow);
    }
    if num == 0 {
        return Ok(0);
    }
    let num_minus_one = num.checked_sub(1).ok_or(SwalError::ArithmeticOverflow)?;
    let q = num_minus_one
        .checked_div(den)
        .ok_or(SwalError::ArithmeticOverflow)?;
    q.checked_add(1).ok_or(SwalError::ArithmeticOverflow)
}

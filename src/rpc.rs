use std::collections::HashMap;
use std::ops::Bound::{Excluded, Unbounded};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::amm::SwapDirection;
use crate::crypto::UnverifiedTx;
use crate::marketplace::{AccessReceipt, DatasetListing};
use crate::node::{NodeHealthReport, NodeMode, OfflineEnqueueError, SwalNode};
use crate::state::{AttestationRecord, SealedBlock};

use crate::storage::{StorageBackend, StorageMode};
use crate::sync::{TransportChannel, TransportKind};
use crate::types::{
    AccountId, BasisPoints, BlockHeight, Hash32, MicroSwal, MicroUsdc, Nonce, SwalError,
};
use crate::vesting::VestingSchedule;

/// Maximum HTTP request body size for `/v1/tx` (256 KiB; covers ML-DSA-65 hybrid txs with headroom).
const MAX_RPC_BODY_BYTES: usize = 262_144;

/// Default maximum admitted `POST /v1/tx` submissions per sender per admission window.
pub const DEFAULT_TX_MAX_PER_SENDER_PER_WINDOW: u32 = 30;
/// Default maximum admitted `POST /v1/tx` submissions across all senders per window (sybil bound).
pub const DEFAULT_TX_MAX_GLOBAL_PER_WINDOW: u32 = 300;
/// Default fixed admission window length, in seconds.
pub const DEFAULT_TX_ADMISSION_WINDOW_SECS: u64 = 60;
/// Default cap on distinct senders tracked by the admission limiter (bounds its memory).
pub const DEFAULT_TX_MAX_TRACKED_SENDERS: usize = 1024;
/// Default cap on transactions held in the node's offline queue (bounds its memory).
pub const DEFAULT_TX_MAX_OFFLINE_QUEUE: usize = 1024;
/// Hard ceiling for `max_per_sender_per_window`: configuration can tune the
/// limiter, but no value (env or code) can make it effectively unlimited.
pub const MAX_TX_MAX_PER_SENDER_PER_WINDOW: u32 = 100_000;
/// Hard ceiling for `max_global_per_window` (see `MAX_TX_MAX_PER_SENDER_PER_WINDOW`).
pub const MAX_TX_MAX_GLOBAL_PER_WINDOW: u32 = 1_000_000;
/// Hard ceiling for the admission window: one day.
pub const MAX_TX_ADMISSION_WINDOW_SECS: u64 = 86_400;
/// Hard ceiling for distinct tracked senders (bounds limiter memory).
pub const MAX_TX_MAX_TRACKED_SENDERS: usize = 65_536;
/// Hard ceiling for the node's offline queue (bounds its memory/disk growth).
pub const MAX_TX_MAX_OFFLINE_QUEUE: usize = 65_536;

/// Defensive admission control for `POST /v1/tx` (write path only; reads are not limited here).
///
/// Defaults are the `DEFAULT_TX_*` constants above. `build_router` overrides them from the
/// environment (`SWAL_TX_MAX_PER_SENDER`, `SWAL_TX_MAX_GLOBAL`, `SWAL_TX_WINDOW_SECS`,
/// `SWAL_TX_MAX_TRACKED_SENDERS`, `SWAL_TX_MAX_OFFLINE_QUEUE`); a missing, unparsable, or zero
/// value falls back to the restrictive default, so admission cannot be disabled via env and a
/// broken configuration never fails open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxAdmissionConfig {
    pub max_per_sender_per_window: u32,
    pub max_global_per_window: u32,
    pub window_secs: u64,
    pub max_tracked_senders: usize,
    pub max_offline_queue: usize,
}

impl TxAdmissionConfig {
    /// Builds a config, replacing any zero field with its documented default (zero never means
    /// "unlimited"; a zero limit would only ever deny, so it is treated as operator error) and
    /// clamping every field to its hard `MAX_TX_*` ceiling, so no configuration source can
    /// disable admission or make the tracked-sender/offline-queue memory unbounded.
    #[must_use]
    pub const fn new(
        max_per_sender_per_window: u32,
        max_global_per_window: u32,
        window_secs: u64,
        max_tracked_senders: usize,
        max_offline_queue: usize,
    ) -> Self {
        Self {
            max_per_sender_per_window: if max_per_sender_per_window == 0 {
                DEFAULT_TX_MAX_PER_SENDER_PER_WINDOW
            } else if max_per_sender_per_window > MAX_TX_MAX_PER_SENDER_PER_WINDOW {
                MAX_TX_MAX_PER_SENDER_PER_WINDOW
            } else {
                max_per_sender_per_window
            },
            max_global_per_window: if max_global_per_window == 0 {
                DEFAULT_TX_MAX_GLOBAL_PER_WINDOW
            } else if max_global_per_window > MAX_TX_MAX_GLOBAL_PER_WINDOW {
                MAX_TX_MAX_GLOBAL_PER_WINDOW
            } else {
                max_global_per_window
            },
            window_secs: if window_secs == 0 {
                DEFAULT_TX_ADMISSION_WINDOW_SECS
            } else if window_secs > MAX_TX_ADMISSION_WINDOW_SECS {
                MAX_TX_ADMISSION_WINDOW_SECS
            } else {
                window_secs
            },
            max_tracked_senders: if max_tracked_senders == 0 {
                DEFAULT_TX_MAX_TRACKED_SENDERS
            } else if max_tracked_senders > MAX_TX_MAX_TRACKED_SENDERS {
                MAX_TX_MAX_TRACKED_SENDERS
            } else {
                max_tracked_senders
            },
            max_offline_queue: if max_offline_queue == 0 {
                DEFAULT_TX_MAX_OFFLINE_QUEUE
            } else if max_offline_queue > MAX_TX_MAX_OFFLINE_QUEUE {
                MAX_TX_MAX_OFFLINE_QUEUE
            } else {
                max_offline_queue
            },
        }
    }

    #[must_use]
    pub fn from_env() -> Self {
        Self::new(
            positive_env_u64(
                "SWAL_TX_MAX_PER_SENDER",
                u64::from(DEFAULT_TX_MAX_PER_SENDER_PER_WINDOW),
            )
            .min(u64::from(u32::MAX)) as u32,
            positive_env_u64(
                "SWAL_TX_MAX_GLOBAL",
                u64::from(DEFAULT_TX_MAX_GLOBAL_PER_WINDOW),
            )
            .min(u64::from(u32::MAX)) as u32,
            positive_env_u64("SWAL_TX_WINDOW_SECS", DEFAULT_TX_ADMISSION_WINDOW_SECS),
            positive_env_u64(
                "SWAL_TX_MAX_TRACKED_SENDERS",
                DEFAULT_TX_MAX_TRACKED_SENDERS as u64,
            ) as usize,
            positive_env_u64(
                "SWAL_TX_MAX_OFFLINE_QUEUE",
                DEFAULT_TX_MAX_OFFLINE_QUEUE as u64,
            ) as usize,
        )
    }
}

impl Default for TxAdmissionConfig {
    fn default() -> Self {
        Self::new(
            DEFAULT_TX_MAX_PER_SENDER_PER_WINDOW,
            DEFAULT_TX_MAX_GLOBAL_PER_WINDOW,
            DEFAULT_TX_ADMISSION_WINDOW_SECS,
            DEFAULT_TX_MAX_TRACKED_SENDERS,
            DEFAULT_TX_MAX_OFFLINE_QUEUE,
        )
    }
}

fn positive_env_u64(name: &str, default: u64) -> u64 {
    // Missing/invalid/zero env falls back to the restrictive default (never to "allow all"),
    // so this is not a fail-open path: the limiter stays engaged with safe defaults.
    parse_positive_u64(std::env::var(name).ok().as_deref(), default)
}

fn parse_positive_u64(raw: Option<&str>, default: u64) -> u64 {
    raw.and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(default)
}

fn tx_window_expired(window_start: u64, now_secs: u64, window_secs: u64) -> bool {
    // A clock reading before the window start (skew) keeps the window open (deny longer).
    now_secs >= window_start && now_secs.saturating_sub(window_start) >= window_secs
}

fn tx_retry_after_secs(window_start: u64, now_secs: u64, window_secs: u64) -> u64 {
    window_start
        .saturating_add(window_secs)
        .saturating_sub(now_secs)
        .max(1)
}

#[derive(Debug)]
struct SenderWindow {
    window_start: u64,
    admitted: u32,
}

/// Bounded-memory fixed-window admission limiter for `POST /v1/tx`.
///
/// Memory is bounded by `max_tracked_senders` entries (expired windows are pruned on each
/// check) plus two scalars for the global window. When the table is full of unexpired senders
/// a new sender is denied (fail-closed) instead of evicting an existing entry, so flooding
/// with fresh identities cannot flush out legitimate senders' accounting.
#[derive(Debug)]
pub struct TxAdmissionLimiter {
    config: TxAdmissionConfig,
    senders: HashMap<AccountId, SenderWindow>,
    global_window_start: Option<u64>,
    global_admitted: u32,
}

impl TxAdmissionLimiter {
    #[must_use]
    pub fn new(config: TxAdmissionConfig) -> Self {
        Self {
            config: TxAdmissionConfig::new(
                config.max_per_sender_per_window,
                config.max_global_per_window,
                config.window_secs,
                config.max_tracked_senders,
                config.max_offline_queue,
            ),
            senders: HashMap::new(),
            global_window_start: None,
            global_admitted: 0,
        }
    }

    #[must_use]
    pub const fn config(&self) -> TxAdmissionConfig {
        self.config
    }

    #[must_use]
    pub fn tracked_senders(&self) -> usize {
        self.senders.len()
    }

    /// Records one admission decision for an already signature-verified sender.
    /// `Ok(())` means the caller may run the expensive preview/commit/enqueue path;
    /// `Err(retry_after_secs)` (always >= 1) means deny with HTTP 429 and mutate nothing.
    pub fn check_and_record(&mut self, sender: AccountId, now_secs: u64) -> Result<(), u64> {
        let config = self.config;
        let window_secs = config.window_secs;

        self.senders
            .retain(|_, entry| !tx_window_expired(entry.window_start, now_secs, window_secs));

        let global_expired = self
            .global_window_start
            .is_none_or(|start| tx_window_expired(start, now_secs, window_secs));
        if global_expired {
            self.global_window_start = Some(now_secs);
            self.global_admitted = 0;
        }
        let global_start = self.global_window_start.unwrap_or(now_secs);
        if self.global_admitted >= config.max_global_per_window {
            return Err(tx_retry_after_secs(global_start, now_secs, window_secs));
        }

        match self.senders.get_mut(&sender) {
            Some(entry) => {
                if entry.admitted >= config.max_per_sender_per_window {
                    return Err(tx_retry_after_secs(
                        entry.window_start,
                        now_secs,
                        window_secs,
                    ));
                }
                entry.admitted = entry.admitted.saturating_add(1);
            }
            None => {
                if self.senders.len() >= config.max_tracked_senders {
                    let retry_after_secs = self
                        .senders
                        .values()
                        .map(|entry| tx_retry_after_secs(entry.window_start, now_secs, window_secs))
                        .min()
                        .unwrap_or_else(|| window_secs.max(1));
                    return Err(retry_after_secs);
                }
                self.senders.insert(
                    sender,
                    SenderWindow {
                        window_start: now_secs,
                        admitted: 1,
                    },
                );
            }
        }
        self.global_admitted = self.global_admitted.saturating_add(1);
        Ok(())
    }
}

/// Shared HTTP/RPC state wrapping `SwalNode` behind an async `RwLock`.
pub struct RpcContext<P, R, H> {
    pub node: Arc<RwLock<SwalNode<P, R, H>>>,
    pub proposer_key: Arc<SigningKey>,
    pub tx_admission_config: TxAdmissionConfig,
    pub tx_admission: Arc<Mutex<TxAdmissionLimiter>>,
    write_lock: Arc<tokio::sync::Mutex<()>>,
}

impl<P, R, H> Clone for RpcContext<P, R, H> {
    fn clone(&self) -> Self {
        Self {
            node: Arc::clone(&self.node),
            proposer_key: Arc::clone(&self.proposer_key),
            tx_admission_config: self.tx_admission_config,
            tx_admission: Arc::clone(&self.tx_admission),
            write_lock: Arc::clone(&self.write_lock),
        }
    }
}

impl<P, R, H> RpcContext<P, R, H> {
    #[must_use]
    pub fn new(node: Arc<RwLock<SwalNode<P, R, H>>>, proposer_key: SigningKey) -> Self {
        Self::with_admission_config(node, proposer_key, TxAdmissionConfig::default())
    }

    #[must_use]
    pub fn with_admission_config(
        node: Arc<RwLock<SwalNode<P, R, H>>>,
        proposer_key: SigningKey,
        config: TxAdmissionConfig,
    ) -> Self {
        let config = TxAdmissionConfig::new(
            config.max_per_sender_per_window,
            config.max_global_per_window,
            config.window_secs,
            config.max_tracked_senders,
            config.max_offline_queue,
        );
        Self {
            node,
            proposer_key: Arc::new(proposer_key),
            tx_admission_config: config,
            tx_admission: Arc::new(Mutex::new(TxAdmissionLimiter::new(config))),
            write_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadyResponse {
    pub ready: bool,
    pub height: BlockHeight,
    pub state_root: Hash32,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateSummaryResponse {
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountResponse {
    pub account_id: AccountId,
    pub nonce: Nonce,
    pub swal_balance: MicroSwal,
    pub usdc_balance: MicroUsdc,
    pub karma: BasisPoints,
    pub spendable_swal: MicroSwal,
    pub is_verified_operator: bool,
    pub vesting: Option<VestingSchedule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationLookupResponse {
    pub attested: bool,
    pub record: Option<AttestationRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketplaceAccessResponse {
    pub has_access: bool,
    pub receipt: Option<AccessReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxSubmitResponse {
    pub queued: bool,
    pub tx_hash: Hash32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch_hash: Option<Hash32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_hash: Option<Hash32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height: Option<BlockHeight>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<TransportKind>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockSummaryResponse {
    pub height: BlockHeight,
    pub hash: Hash32,
    pub prev_hash: Hash32,
    pub state_root: Hash32,
    pub tx_merkle_root: Hash32,
    pub timestamp: u64,
    pub proposer: AccountId,
    pub tx_count: usize,
}

impl BlockSummaryResponse {
    fn from_sealed(block: &SealedBlock) -> Self {
        Self {
            height: block.header.height,
            hash: block.hash,
            prev_hash: block.header.prev_hash,
            state_root: block.header.state_root,
            tx_merkle_root: block.header.tx_merkle_root,
            timestamp: block.header.timestamp,
            proposer: block.header.proposer,
            tx_count: block.transactions.len(),
        }
    }
}

#[derive(Deserialize)]
struct ListingQuery {
    after: Option<Hash32>,
    limit: Option<usize>,
}

#[derive(Serialize)]
struct ListingRow {
    dataset_id: Hash32,
    creator: AccountId,
    content_hash: Hash32,
    price_swal: String,
    resource_kind: String,
    listed_at_height: BlockHeight,
}

impl From<&DatasetListing> for ListingRow {
    fn from(listing: &DatasetListing) -> Self {
        Self {
            dataset_id: listing.dataset_id,
            creator: listing.creator,
            content_hash: listing.content_hash,
            price_swal: listing.price_swal.get().to_string(),
            resource_kind: listing.resource_kind.clone(),
            listed_at_height: listing.listed_at_height,
        }
    }
}

#[derive(Serialize)]
struct ListingPage {
    listings: Vec<ListingRow>,
    next_cursor: Option<Hash32>,
}

#[derive(Deserialize)]
struct AmmQuoteQuery {
    direction: SwapDirection,
    amount_in: String,
}

#[derive(Serialize)]
struct AmmQuoteResponse {
    direction: SwapDirection,
    amount_in: String,
    amount_out: String,
    fee_lp: String,
    fee_burn_swal: String,
    price_impact_bps: u64,
    height: BlockHeight,
}

fn cors_origins(config: &str) -> Vec<HeaderValue> {
    config
        .split(',')
        .map(str::trim)
        .filter(|origin| origin.starts_with("https://") || origin.starts_with("http://"))
        .filter_map(|origin| HeaderValue::from_str(origin).ok())
        .collect()
}

async fn cors_middleware(
    State(origins): State<Arc<Vec<HeaderValue>>>,
    req: Request,
    next: Next,
) -> Response {
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .filter(|origin| origins.contains(origin))
        .cloned();
    let preflight = req.method() == Method::OPTIONS
        && req
            .headers()
            .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);
    let mut response = if preflight && origin.is_some() {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(req).await
    };
    let headers = response.headers_mut();
    headers.append(header::VARY, HeaderValue::from_static("Origin"));
    if let Some(origin) = origin {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        // Without this, cross-origin JS cannot read Retry-After on
        // 429/503 responses and the SDK cannot honour admission backoff.
        headers.insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            HeaderValue::from_static("Retry-After"),
        );
        if preflight {
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static("GET, POST"),
            );
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_static("content-type"),
            );
        }
    }
    response
}

/// Builds the Axum 0.8 HTTP/JSON-RPC router.
pub fn build_router<P, R, H>(ctx: RpcContext<P, R, H>) -> Router
where
    P: TransportChannel + 'static,
    R: TransportChannel + 'static,
    H: TransportChannel + 'static,
{
    build_router_with_config(
        ctx,
        &std::env::var("SWAL_CORS_ORIGINS").unwrap_or_default(),
        TxAdmissionConfig::from_env(),
    )
}

fn build_router_with_config<P, R, H>(
    mut ctx: RpcContext<P, R, H>,
    config: &str,
    admission: TxAdmissionConfig,
) -> Router
where
    P: TransportChannel + 'static,
    R: TransportChannel + 'static,
    H: TransportChannel + 'static,
{
    let admission = TxAdmissionConfig::new(
        admission.max_per_sender_per_window,
        admission.max_global_per_window,
        admission.window_secs,
        admission.max_tracked_senders,
        admission.max_offline_queue,
    );
    ctx.tx_admission_config = admission;
    ctx.tx_admission = Arc::new(Mutex::new(TxAdmissionLimiter::new(admission)));
    Router::new()
        .route("/healthz", get(get_healthz::<P, R, H>))
        .route("/readyz", get(get_readyz::<P, R, H>))
        .route("/v1/state/summary", get(get_state_summary::<P, R, H>))
        .route("/v1/blocks/latest", get(get_latest_block::<P, R, H>))
        .route("/v1/blocks/{height}", get(get_block_by_height::<P, R, H>))
        .route("/v1/accounts/{id}", get(get_account::<P, R, H>))
        .route(
            "/v1/attestations/{batch_hash}",
            get(get_attestation::<P, R, H>),
        )
        .route(
            "/v1/marketplace/access/{dataset_id}/{buyer}",
            get(get_marketplace_access::<P, R, H>),
        )
        .route("/v1/marketplace/listings", get(get_listings::<P, R, H>))
        .route("/v1/amm/quote", get(get_amm_quote::<P, R, H>))
        .route("/v1/tx", post(post_tx::<P, R, H>))
        .layer(DefaultBodyLimit::max(MAX_RPC_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            Arc::new(cors_origins(config)),
            cors_middleware,
        ))
        .with_state(ctx)
}

fn map_error(err: &SwalError) -> (StatusCode, Json<ErrorResponse>) {
    let status = match err {
        SwalError::DuplicateAttestation
        | SwalError::DatasetAlreadyListed
        | SwalError::DatasetContentAlreadyListed
        | SwalError::AlreadyPurchased
        | SwalError::GovernanceActionAlreadyExecuted { .. }
        | SwalError::WorkProofAlreadyConsumed { .. } => StatusCode::CONFLICT,
        SwalError::DatasetNotFound => StatusCode::NOT_FOUND,
        SwalError::KarmaEpochCapExceeded { .. }
        | SwalError::IncentiveEpochCapExceeded { .. }
        | SwalError::OfflineQueueFull => StatusCode::TOO_MANY_REQUESTS,
        SwalError::StorageReadOnly
        | SwalError::SubsystemPaused { .. }
        | SwalError::StorageIo(_)
        | SwalError::TransportError(_) => StatusCode::SERVICE_UNAVAILABLE,
        SwalError::HoneypotTriggered { .. }
        | SwalError::IncentivePoolNonWithdrawable
        | SwalError::SelfPurchase => StatusCode::FORBIDDEN,
        SwalError::InvalidSignature
        | SwalError::HybridSignatureRequired
        | SwalError::MissingPqPublicKey
        | SwalError::InvalidPqPublicKey { .. }
        | SwalError::DelegationExpired { .. }
        | SwalError::DelegationScopeViolation { .. }
        | SwalError::DelegationRevoked { .. }
        | SwalError::DelegationQuotaExhausted { .. }
        | SwalError::UnsupportedSignatureSuite(_)
        | SwalError::InvalidHexEncoding { .. }
        | SwalError::InvalidNonce { .. }
        | SwalError::InsufficientBalance { .. }
        | SwalError::VestingLocked { .. }
        | SwalError::KarmaNonTransferable
        | SwalError::BasisPointsOutOfRange { .. }
        | SwalError::Unauthorized
        | SwalError::InsufficientMultisigApprovals { .. }
        | SwalError::GovernanceActionExpired { .. }
        | SwalError::InvalidAuthoritySet { .. }
        | SwalError::ZeroAmount
        | SwalError::InvalidVestingSchedule { .. }
        | SwalError::EmptyPool
        | SwalError::SlippageExceeded { .. }
        | SwalError::PriceImpactCircuitBreaker { .. }
        | SwalError::NonMonotonicTimestamp { .. }
        | SwalError::IncentivePoolDepleted { .. }
        | SwalError::InvalidResourceKind { .. } => StatusCode::BAD_REQUEST,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    // Never echo internal error details (filesystem paths, transport endpoint
    // URLs, OS messages) to RPC clients: 5xx responses carry a generic
    // subsystem message only. Deterministic domain errors keep their detail.
    let message = match err {
        SwalError::StorageIo(_) => "storage unavailable".to_owned(),
        SwalError::TransportError(_) => "transport unavailable".to_owned(),
        _ if status == StatusCode::INTERNAL_SERVER_ERROR => "internal server error".to_owned(),
        _ => err.to_string(),
    };
    (status, Json(ErrorResponse { error: message }))
}

fn error_response(status: StatusCode, error: String, retry_after_secs: Option<u64>) -> Response {
    let mut response = (status, Json(ErrorResponse { error })).into_response();
    if let Some(secs) = retry_after_secs
        && let Ok(value) = HeaderValue::from_str(&secs.max(1).to_string())
    {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

fn map_error_response(err: &SwalError) -> Response {
    let (status, body) = map_error(err);
    (status, body).into_response()
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

async fn get_healthz<P, R, H>(
    State(ctx): State<RpcContext<P, R, H>>,
) -> (StatusCode, Json<NodeHealthReport>)
where
    P: TransportChannel,
    R: TransportChannel,
    H: TransportChannel,
{
    let node = ctx.node.read().await;
    let report = node.health_report();
    let status = match report.mode {
        NodeMode::Paused | NodeMode::DegradedStorage => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::OK,
    };
    (status, Json(report))
}

async fn get_readyz<P, R, H>(
    State(ctx): State<RpcContext<P, R, H>>,
) -> (StatusCode, Json<ReadyResponse>)
where
    P: TransportChannel,
    R: TransportChannel,
    H: TransportChannel,
{
    let node = ctx.node.read().await;
    let height = node.chain.height();
    let state_root = node.chain.state.compute_state_root();

    if node.storage.mode() == StorageMode::DegradedReadOnly {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ReadyResponse {
                ready: false,
                height,
                state_root,
                reason: Some("storage is in DegradedReadOnly mode".into()),
            }),
        );
    }

    match node.chain.verify_head(state_root) {
        Ok(()) => (
            StatusCode::OK,
            Json(ReadyResponse {
                ready: true,
                height,
                state_root,
                reason: None,
            }),
        ),
        Err(err) => {
            // Internal detail (heights, reasons, paths) goes to the server
            // log only; the /readyz body stays generic so readiness probes
            // and RPC clients learn nothing about the failure internals.
            eprintln!("readyz: chain verification failed: {err}");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ReadyResponse {
                    ready: false,
                    height,
                    state_root,
                    reason: Some("chain verification failed".into()),
                }),
            )
        }
    }
}

async fn get_state_summary<P, R, H>(
    State(ctx): State<RpcContext<P, R, H>>,
) -> Json<StateSummaryResponse>
where
    P: TransportChannel,
    R: TransportChannel,
    H: TransportChannel,
{
    let node = ctx.node.read().await;
    let st = &node.chain.state;
    Json(StateSummaryResponse {
        height: node.chain.height(),
        state_root: st.compute_state_root(),
        circulating_swal: st.circulating_swal,
        total_burned: st.total_burned,
        amm_reserve_swal: st.amm.reserve_swal,
        amm_reserve_usdc: st.amm.reserve_usdc,
        incentive_pool_swal: st.incentive_pool.balance,
        dataset_count: st.datasets.len(),
        attestation_count: st.attestations.len(),
        pending_bridge_settlements: st.pending_bridge_settlements.len(),
    })
}

async fn get_account<P, R, H>(
    State(ctx): State<RpcContext<P, R, H>>,
    Path(id_hex): Path<String>,
) -> Result<Json<AccountResponse>, (StatusCode, Json<ErrorResponse>)>
where
    P: TransportChannel,
    R: TransportChannel,
    H: TransportChannel,
{
    let account_id = AccountId::from_hex(&id_hex).map_err(|e| map_error(&e))?;
    let node = ctx.node.read().await;
    let height = node.chain.height();
    let acc = node.chain.account(&account_id);
    let spendable_swal = acc.spendable_swal(height).map_err(|e| map_error(&e))?;

    Ok(Json(AccountResponse {
        account_id,
        nonce: acc.nonce,
        swal_balance: acc.swal_balance,
        usdc_balance: acc.usdc_balance,
        karma: acc.karma,
        spendable_swal,
        is_verified_operator: acc.is_verified_operator,
        vesting: acc.vesting,
    }))
}

async fn get_attestation<P, R, H>(
    State(ctx): State<RpcContext<P, R, H>>,
    Path(batch_hash_hex): Path<String>,
) -> Result<(StatusCode, Json<AttestationLookupResponse>), (StatusCode, Json<ErrorResponse>)>
where
    P: TransportChannel,
    R: TransportChannel,
    H: TransportChannel,
{
    let batch_hash = Hash32::from_hex(&batch_hash_hex).map_err(|e| map_error(&e))?;
    let node = ctx.node.read().await;
    match node.chain.state.attestations.get(&batch_hash).cloned() {
        Some(record) => Ok((
            StatusCode::OK,
            Json(AttestationLookupResponse {
                attested: true,
                record: Some(record),
            }),
        )),
        None => Ok((
            StatusCode::NOT_FOUND,
            Json(AttestationLookupResponse {
                attested: false,
                record: None,
            }),
        )),
    }
}

async fn get_marketplace_access<P, R, H>(
    State(ctx): State<RpcContext<P, R, H>>,
    Path((dataset_id_hex, buyer_hex)): Path<(String, String)>,
) -> Result<(StatusCode, Json<MarketplaceAccessResponse>), (StatusCode, Json<ErrorResponse>)>
where
    P: TransportChannel,
    R: TransportChannel,
    H: TransportChannel,
{
    let dataset_id = Hash32::from_hex(&dataset_id_hex).map_err(|e| map_error(&e))?;
    let buyer = AccountId::from_hex(&buyer_hex).map_err(|e| map_error(&e))?;
    let node = ctx.node.read().await;
    match node.chain.access_receipt(&dataset_id, &buyer).cloned() {
        Some(receipt) => Ok((
            StatusCode::OK,
            Json(MarketplaceAccessResponse {
                has_access: true,
                receipt: Some(receipt),
            }),
        )),
        None => Ok((
            StatusCode::NOT_FOUND,
            Json(MarketplaceAccessResponse {
                has_access: false,
                receipt: None,
            }),
        )),
    }
}

async fn get_latest_block<P, R, H>(
    State(ctx): State<RpcContext<P, R, H>>,
) -> Result<Json<BlockSummaryResponse>, (StatusCode, Json<ErrorResponse>)>
where
    P: TransportChannel,
    R: TransportChannel,
    H: TransportChannel,
{
    let node = ctx.node.read().await;
    match node.chain.blocks.last() {
        Some(block) => Ok(Json(BlockSummaryResponse::from_sealed(block))),
        None => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "chain has no blocks".into(),
            }),
        )),
    }
}

async fn get_block_by_height<P, R, H>(
    State(ctx): State<RpcContext<P, R, H>>,
    Path(height): Path<u64>,
) -> Result<Json<BlockSummaryResponse>, (StatusCode, Json<ErrorResponse>)>
where
    P: TransportChannel,
    R: TransportChannel,
    H: TransportChannel,
{
    let node = ctx.node.read().await;
    let found = usize::try_from(height)
        .ok()
        .and_then(|idx| node.chain.blocks.get(idx))
        .filter(|b| b.header.height.get() == height);
    match found {
        Some(block) => Ok(Json(BlockSummaryResponse::from_sealed(block))),
        None => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("block at height {height} not found"),
            }),
        )),
    }
}

async fn get_listings<P, R, H>(
    State(ctx): State<RpcContext<P, R, H>>,
    Query(query): Query<ListingQuery>,
) -> Json<ListingPage>
where
    P: TransportChannel,
    R: TransportChannel,
    H: TransportChannel,
{
    let limit = query.limit.unwrap_or(25).clamp(1, 100);
    let start = query.after.map_or(Unbounded, Excluded);
    let node = ctx.node.read().await;
    let mut entries = node.chain.state.datasets.range((start, Unbounded));
    let listings: Vec<_> = entries
        .by_ref()
        .take(limit)
        .map(|(_, listing)| ListingRow::from(listing))
        .collect();
    let next_cursor = entries
        .next()
        .and_then(|_| listings.last().map(|row| row.dataset_id));
    Json(ListingPage {
        listings,
        next_cursor,
    })
}

async fn get_amm_quote<P, R, H>(
    State(ctx): State<RpcContext<P, R, H>>,
    Query(query): Query<AmmQuoteQuery>,
) -> Result<Json<AmmQuoteResponse>, (StatusCode, Json<ErrorResponse>)>
where
    P: TransportChannel,
    R: TransportChannel,
    H: TransportChannel,
{
    // Decimal digits only: u128::parse alone would also accept a leading
    // '+', and its negative/overflow rejections deserve one explicit shape.
    // (Non-finite/non-integer spellings never parse as u128 either way.)
    if query.amount_in.is_empty() || !query.amount_in.bytes().all(|b| b.is_ascii_digit()) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "amount_in must be a decimal u128".into(),
            }),
        ));
    }
    let amount_in = query.amount_in.parse::<u128>().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "amount_in must be a decimal u128".into(),
            }),
        )
    })?;
    let (height, mut pool) = {
        let node = ctx.node.read().await;
        (node.chain.height(), node.chain.state.amm.clone())
    };
    let next_height = height.next().map_err(|error| map_error(&error))?;
    let outcome = match query.direction {
        SwapDirection::SwalToUsdc => pool.swap_swal_for_usdc(amount_in, 0, next_height),
        SwapDirection::UsdcToSwal => pool.swap_usdc_for_swal(amount_in, 0, next_height),
    }
    .map_err(|error| map_error(&error))?;
    Ok(Json(AmmQuoteResponse {
        direction: query.direction,
        amount_in: amount_in.to_string(),
        amount_out: outcome.amount_out.to_string(),
        fee_lp: outcome.fee_lp.to_string(),
        fee_burn_swal: outcome.fee_burn_swal.get().to_string(),
        price_impact_bps: outcome.price_impact_bps,
        height,
    }))
}

/// Runs the submission in its own task: a client that disconnects drops the handler
/// future, and stopping between the WAL append and the in-memory commit would let the
/// next transaction write a second block at the same height.
async fn post_tx<P, R, H>(
    State(ctx): State<RpcContext<P, R, H>>,
    Json(raw_tx): Json<UnverifiedTx>,
) -> Response
where
    P: TransportChannel + 'static,
    R: TransportChannel + 'static,
    H: TransportChannel + 'static,
{
    match tokio::spawn(submit_tx(ctx, raw_tx)).await {
        Ok(response) => response,
        Err(err) => {
            eprintln!("post_tx: submission task failed: {err}");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal error".into(),
                None,
            )
        }
    }
}

async fn submit_tx<P, R, H>(ctx: RpcContext<P, R, H>, raw_tx: UnverifiedTx) -> Response
where
    P: TransportChannel,
    R: TransportChannel,
    H: TransportChannel,
{
    // Pre-commit validation under a short read guard so concurrent reads and signature
    // checks run in parallel without blocking on the global write lock.
    let (chain_id, tx_hash, batch_hash, verified, verified_pq_key, transport_coord) = {
        let node = ctx.node.read().await;

        // Storage ReadOnly guard before mutating or accepting writes.
        if node.storage.mode() == StorageMode::DegradedReadOnly {
            return map_error_response(&SwalError::StorageReadOnly);
        }

        let chain_id = node.chain.state.chain_id;
        let tx_hash = raw_tx.tx_hash(chain_id);
        let batch_hash = raw_tx.payload.attestation_batch_hash();

        // Authenticate first: the admission sender is only trustworthy after signature
        // verification, and unverified submissions must not consume quota or limiter memory.
        let verified = match node.chain.state.verify_tx(raw_tx) {
            Ok(verified) => verified,
            Err(err) => return map_error_response(&err),
        };
        let verified_pq_key = node
            .chain
            .state
            .accounts
            .get(&verified.sender())
            .and_then(|acc| acc.ml_dsa_65_pubkey.clone());
        let transport_coord = node.transport_coordinator();
        (
            chain_id,
            tx_hash,
            batch_hash,
            verified,
            verified_pq_key,
            transport_coord,
        )
    };

    // Defensive admission control (fail-closed): a poisoned limiter denies instead of
    // allowing, and a denied submission mutates no chain state and enqueues nothing.
    // The decision is recorded outside `ctx.node` before acquiring the write mutex.
    let admission = match ctx.tx_admission.lock() {
        Ok(mut limiter) => limiter.check_and_record(verified.sender(), current_unix_secs()),
        Err(_) => {
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "tx admission control unavailable".into(),
                None,
            );
        }
    };
    if let Err(retry_after_secs) = admission {
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "too many requests: tx admission limit exceeded".into(),
            Some(retry_after_secs),
        );
    }

    // Serialize concurrent `POST /v1/tx` commits with a dedicated async write mutex
    // instead of holding `ctx.node.write().await` across disk or network I/O.
    let _write_guard = ctx.write_lock.lock().await;

    // RPC Fallback: when transport is degraded/offline, validate the transaction under a
    // short read lock and enqueue into the persistent idempotent OfflineQueue (flushed on
    // `spawn_blocking`) without holding `ctx.node.write().await`.
    if transport_coord.is_degraded().await {
        let verified = {
            let node = ctx.node.read().await;
            if node.storage.mode() == StorageMode::DegradedReadOnly {
                return map_error_response(&SwalError::StorageReadOnly);
            }
            let current_pq_key = node
                .chain
                .state
                .accounts
                .get(&verified.sender())
                .and_then(|acc| acc.ml_dsa_65_pubkey.as_deref());
            let verified = if current_pq_key != verified_pq_key.as_deref() {
                match node.chain.state.verify_tx(verified.into_unverified()) {
                    Ok(v) => v,
                    Err(err) => return map_error_response(&err),
                }
            } else {
                verified
            };

            let next_height = match node.chain.height().next() {
                Ok(height) => height,
                Err(err) => return map_error_response(&err),
            };
            let mut preview = node.chain.state.clone();
            if let Err(err) = preview.apply_tx(&verified, next_height) {
                return map_error_response(&err);
            }
            verified
        };

        match transport_coord
            .enqueue_offline_with_cap(
                chain_id,
                verified.into_unverified(),
                ctx.tx_admission_config.max_offline_queue,
            )
            .await
        {
            Ok(_) => {}
            Err(OfflineEnqueueError::QueueFull) => {
                return error_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    "too many requests: offline tx queue full".into(),
                    Some(ctx.tx_admission_config.window_secs),
                );
            }
            Err(OfflineEnqueueError::Swal(err)) => return map_error_response(&err),
        }

        return (
            StatusCode::ACCEPTED,
            Json(TxSubmitResponse {
                queued: true,
                tx_hash,
                batch_hash,
                block_hash: None,
                height: None,
                transport: Some(TransportKind::OfflineQueue),
            }),
        )
            .into_response();
    }

    // Phase 1: Draft and seal candidate block under `write_lock` + a short read guard,
    // reusing the single draft-and-seal pass with no redundant state preview clone or
    // duplicate `verify_tx` execution.
    let (draft, mut storage) = {
        let node = ctx.node.read().await;
        if node.storage.mode() == StorageMode::DegradedReadOnly {
            return map_error_response(&SwalError::StorageReadOnly);
        }
        let current_pq_key = node
            .chain
            .state
            .accounts
            .get(&verified.sender())
            .and_then(|acc| acc.ml_dsa_65_pubkey.as_deref());
        let verified = if current_pq_key != verified_pq_key.as_deref() {
            match node.chain.state.verify_tx(verified.into_unverified()) {
                Ok(v) => v,
                Err(err) => return map_error_response(&err),
            }
        } else {
            verified
        };

        let last_ts = node.chain.blocks.last().map_or(0, |b| b.header.timestamp);
        let ts = current_unix_secs().max(last_ts);
        let draft = match node.chain.draft_block_verified(ts, vec![verified]) {
            Ok(draft) => draft,
            Err(err) => return map_error_response(&err),
        };
        (draft, node.storage.clone())
    };

    let (sealed, new_state) = match draft.seal(&ctx.proposer_key) {
        Ok(res) => res,
        Err(err) => return map_error_response(&err),
    };

    // Phase 2: Append sealed block to the WAL outside `ctx.node` (crash durability:
    // readers never observe a block before `append_block` completes `fsync`).
    if let Err(err) = storage.append_block(&sealed).await {
        let mut node = ctx.node.write().await;
        node.storage.enter_read_only();
        return map_error_response(&err);
    }

    let interval = storage.snapshot_interval();
    let should_snapshot = interval > 0
        && sealed
            .header
            .height
            .get()
            .checked_rem(interval)
            .is_some_and(|r| r == 0);
    let snapshot_state = if should_snapshot {
        Some(new_state.clone())
    } else {
        None
    };

    // Phase 3: Acquire `ctx.node.write().await` ONLY to commit the sealed block and
    // new `SwalState` in memory, then release immediately.
    let committed_height = {
        let mut node = ctx.node.write().await;
        node.chain.commit_sealed(sealed.clone(), new_state);
        node.chain.height()
    };

    // Phase 4: Run periodic snapshot persistence (single-pass on `spawn_blocking`) and
    // `broadcast_block` after releasing `ctx.node.write().await`.
    if let Some(snap_state) = snapshot_state
        && let Err(err) = storage
            .save_snapshot_state(committed_height, snap_state)
            .await
    {
        let mut node = ctx.node.write().await;
        node.storage.enter_read_only();
        return map_error_response(&err);
    }

    let active_transport = transport_coord.broadcast_block(&sealed).await;

    (
        StatusCode::OK,
        Json(TxSubmitResponse {
            queued: false,
            tx_hash,
            batch_hash,
            block_hash: Some(sealed.hash),
            height: Some(committed_height),
            transport: Some(active_transport),
        }),
    )
        .into_response()
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects
)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use ed25519_dalek::SigningKey;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::*;
    use crate::amm::AmmPool;
    use crate::crypto::{AppSource, TxPayload, sha256_domain};
    use crate::governance::AuthoritySet;
    use crate::state::{GenesisAccount, SwalChain};
    use crate::storage::WalFileStorage;
    use crate::sync::{
        EdgeMeshChannel, HttpBatchChannel, OfflineTxQueue, ResilientTransport, WsRelayChannel,
    };
    use crate::types::{ChainId, SWAL_UNIT};

    const RPC_CHAIN_ID: ChainId = ChainId::new(202603);

    fn temp_dir(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("swal_rpc_test_{label}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn build_test_rpc(
        label: &str,
        primary_online: bool,
    ) -> (
        Router,
        Arc<RwLock<SwalNode<EdgeMeshChannel, WsRelayChannel, HttpBatchChannel>>>,
        SigningKey,
        SigningKey,
        std::path::PathBuf,
    ) {
        build_test_rpc_with_admission(label, primary_online, TxAdmissionConfig::default()).await
    }

    async fn build_test_rpc_with_admission(
        label: &str,
        primary_online: bool,
        admission: TxAdmissionConfig,
    ) -> (
        Router,
        Arc<RwLock<SwalNode<EdgeMeshChannel, WsRelayChannel, HttpBatchChannel>>>,
        SigningKey,
        SigningKey,
        std::path::PathBuf,
    ) {
        let dir = temp_dir(label);
        let auth1 = SigningKey::from_bytes(&[1u8; 32]);
        let auth2 = SigningKey::from_bytes(&[2u8; 32]);
        let fize_sk = SigningKey::from_bytes(&[20u8; 32]);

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
            RPC_CHAIN_ID,
            authorities,
            &auth1,
            1_700_000_000,
            vec![GenesisAccount {
                account_id: AccountId(fize_sk.verifying_key().to_bytes()),
                swal_balance: MicroSwal::new(10_000 * SWAL_UNIT),
                usdc_balance: MicroUsdc::new(5_000 * SWAL_UNIT),
                karma: BasisPoints::ZERO_FEE_THRESHOLD,
                is_verified_operator: true,
                vesting: None,
            }],
            amm,
        )
        .unwrap();

        let storage = WalFileStorage::open(&dir, 5).unwrap();
        let queue =
            OfflineTxQueue::open_persistent(dir.join("offline_queue.json"), RPC_CHAIN_ID).unwrap();
        let transport = ResilientTransport::new(
            EdgeMeshChannel::new(primary_online),
            WsRelayChannel::new(vec![("wss://relay.swal.net".into(), false)], 100, 2_000),
            HttpBatchChannel::new(false),
            queue,
        );

        let node = SwalNode::init(chain, storage, transport, 5_000)
            .await
            .unwrap();
        let shared = Arc::new(RwLock::new(node));
        let router = build_router_with_config(
            RpcContext::with_admission_config(Arc::clone(&shared), auth1.clone(), admission),
            "",
            admission,
        );
        (router, shared, auth1, fize_sk, dir)
    }

    #[tokio::test]
    async fn test_rpc_healthz_readyz_and_state_summary() {
        let (app, _node, _auth, _fize, dir) = build_test_rpc("health_summary", true).await;

        let health_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health_resp.status(), StatusCode::OK);
        let health_bytes = health_resp.into_body().collect().await.unwrap().to_bytes();
        let health: NodeHealthReport = serde_json::from_slice(&health_bytes).unwrap();
        assert_eq!(health.mode, NodeMode::Normal);
        assert_eq!(health.height, BlockHeight::ZERO);

        let ready_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ready_resp.status(), StatusCode::OK);

        let summary_resp = app
            .oneshot(
                Request::builder()
                    .uri("/v1/state/summary")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(summary_resp.status(), StatusCode::OK);
        let summary_bytes = summary_resp.into_body().collect().await.unwrap().to_bytes();
        let summary: StateSummaryResponse = serde_json::from_slice(&summary_bytes).unwrap();
        assert_eq!(summary.height, BlockHeight::ZERO);
        assert_eq!(summary.attestation_count, 0);
        assert_eq!(
            summary.amm_reserve_swal,
            MicroSwal::new(10_000_000 * SWAL_UNIT)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_rpc_attestation_commit_lookup_and_duplicate_conflict_409() {
        let (app, _node, _auth, fize_sk, dir) = build_test_rpc("attest_409", true).await;
        let batch_hash = sha256_domain(b"RPC_TEST", &[b"fize-pos-2026-001"]);

        let tx0 = UnverifiedTx::sign_ed25519(
            RPC_CHAIN_ID,
            &fize_sk,
            Nonce::new(0),
            TxPayload::AttestEvent {
                app: AppSource::Fize,
                batch_hash,
                record_count: 42,
                event_timestamp: 1_700_000_100,
            },
        );

        let post_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/tx")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&tx0).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(post_resp.status(), StatusCode::OK);

        // Verify GET /v1/attestations/{batch_hash} finds it on-chain.
        let get_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/attestations/{batch_hash}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_resp.status(), StatusCode::OK);
        let body = get_resp.into_body().collect().await.unwrap().to_bytes();
        let lookup: AttestationLookupResponse = serde_json::from_slice(&body).unwrap();
        assert!(lookup.attested);
        assert_eq!(lookup.record.unwrap().batch_hash, batch_hash);

        // Re-submitting same batch_hash with next nonce MUST return 409 Conflict.
        let tx_dup = UnverifiedTx::sign_ed25519(
            RPC_CHAIN_ID,
            &fize_sk,
            Nonce::new(1),
            TxPayload::AttestEvent {
                app: AppSource::Fize,
                batch_hash,
                record_count: 42,
                event_timestamp: 1_700_000_101,
            },
        );
        let dup_resp = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/tx")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&tx_dup).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dup_resp.status(), StatusCode::CONFLICT);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_rpc_degraded_transport_queues_offline_202() {
        let (app, shared, _auth, fize_sk, dir) = build_test_rpc("degraded_202", false).await;
        let batch_hash = sha256_domain(b"RPC_OFFLINE", &[b"shelf-offline-batch"]);

        let tx = UnverifiedTx::sign_ed25519(
            RPC_CHAIN_ID,
            &fize_sk,
            Nonce::new(0),
            TxPayload::AttestEvent {
                app: AppSource::Shelf,
                batch_hash,
                record_count: 19,
                event_timestamp: 1_700_000_200,
            },
        );

        let resp = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/tx")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&tx).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let parsed: TxSubmitResponse = serde_json::from_slice(&bytes).unwrap();
        assert!(parsed.queued);
        assert_eq!(parsed.batch_hash, Some(batch_hash));
        assert_eq!(parsed.transport, Some(TransportKind::OfflineQueue));

        let node = shared.read().await;
        assert_eq!(node.transport.lock().await.offline_queue().len(), 1);
        assert_eq!(node.health_report().mode, NodeMode::DegradedTransport);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_rpc_degraded_read_only_returns_503_without_corrupting_state() {
        let (app, shared, _auth, fize_sk, dir) = build_test_rpc("readonly_503", true).await;
        {
            let mut node = shared.write().await;
            node.storage.enter_read_only();
        }

        // /healthz returns 503 when in DegradedStorage.
        let health_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        // POST /v1/tx returns 503 without mutating state.
        let tx = UnverifiedTx::sign_ed25519(
            RPC_CHAIN_ID,
            &fize_sk,
            Nonce::new(0),
            TxPayload::AttestEvent {
                app: AppSource::GaraG,
                batch_hash: sha256_domain(b"RPC_RO", &[b"garag-batch-1"]),
                record_count: 5,
                event_timestamp: 1_700_000_300,
            },
        );
        let post_resp = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/tx")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&tx).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(post_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        let node = shared.read().await;
        assert_eq!(node.chain.height(), BlockHeight::ZERO);
        assert!(node.chain.verify_chain().is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_rpc_marketplace_list_buy_and_access_verification() {
        let (app, shared, _auth, creator_sk, dir) = build_test_rpc("marketplace_rpc", true).await;
        let buyer_sk = SigningKey::from_bytes(&[33u8; 32]);
        let buyer_id = AccountId(buyer_sk.verifying_key().to_bytes());

        // Fund buyer from creator via POST /v1/tx.
        let fund_tx = UnverifiedTx::sign_ed25519(
            RPC_CHAIN_ID,
            &creator_sk,
            Nonce::new(0),
            TxPayload::TransferSwal {
                to: buyer_id,
                amount: MicroSwal::new(1_000 * SWAL_UNIT),
            },
        );
        let fund_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/tx")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&fund_tx).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(fund_resp.status(), StatusCode::OK);

        let dataset_id = sha256_domain(b"XAVIER_DS", &[b"embeddings-latam-pos-v1"]);
        let content_hash = sha256_domain(b"XAVIER_PACK", &[b"swalpack-cbor-zstd-payload"]);

        // Before purchase: GET /v1/marketplace/access/{dataset_id}/{buyer} returns 404.
        let before_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/marketplace/access/{dataset_id}/{buyer_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(before_resp.status(), StatusCode::NOT_FOUND);

        // Creator lists dataset on-chain (metadata only).
        let list_tx = UnverifiedTx::sign_ed25519(
            RPC_CHAIN_ID,
            &creator_sk,
            Nonce::new(1),
            TxPayload::ListDataset {
                dataset_id,
                content_hash,
                price_swal: MicroSwal::new(500 * SWAL_UNIT),
                resource_kind: "embeddings".into(),
            },
        );
        let list_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/tx")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&list_tx).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);

        // Buyer purchases access (90% creator, 8% burned, 2% IncentivePool).
        let buy_tx = UnverifiedTx::sign_ed25519(
            RPC_CHAIN_ID,
            &buyer_sk,
            Nonce::new(0),
            TxPayload::BuyDatasetAccess { dataset_id },
        );
        let buy_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/tx")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&buy_tx).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(buy_resp.status(), StatusCode::OK);

        // After purchase: Xavier verifies receipt via GET /v1/marketplace/access/{dataset_id}/{buyer}.
        let after_resp = app
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/marketplace/access/{dataset_id}/{buyer_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(after_resp.status(), StatusCode::OK);
        let body = after_resp.into_body().collect().await.unwrap().to_bytes();
        let parsed: MarketplaceAccessResponse = serde_json::from_slice(&body).unwrap();
        assert!(parsed.has_access);
        let receipt = parsed.receipt.unwrap();
        assert_eq!(receipt.dataset_id, dataset_id);
        assert_eq!(receipt.buyer, buyer_id);
        assert_eq!(receipt.content_hash, content_hash);
        assert_eq!(receipt.price_paid_swal, MicroSwal::new(500 * SWAL_UNIT));

        let node = shared.read().await;
        assert_eq!(
            node.chain.state.total_burned,
            MicroSwal::new(40 * SWAL_UNIT)
        );
        assert_eq!(
            node.chain.state.incentive_pool.balance,
            MicroSwal::new(10 * SWAL_UNIT)
        );
        assert!(node.chain.verify_chain().is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cors_preflight_grants_only_configured_origin() {
        let app = Router::new()
            .route("/v1/tx", post(|| async { StatusCode::OK }))
            .layer(middleware::from_fn_with_state(
                Arc::new(cors_origins("https://app.example, *")),
                cors_middleware,
            ));
        for (origin, status) in [
            ("https://app.example", StatusCode::NO_CONTENT),
            ("https://other.example", StatusCode::METHOD_NOT_ALLOWED),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::OPTIONS)
                        .uri("/v1/tx")
                        .header(header::ORIGIN, origin)
                        .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), status);
            assert_eq!(
                response.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN),
                (status == StatusCode::NO_CONTENT)
                    .then(|| HeaderValue::from_str(origin).unwrap())
                    .as_ref(),
            );
            // Retry-After must be readable cross-origin on 429/503, or the
            // SDK admission backoff can never observe it.
            assert_eq!(
                response
                    .headers()
                    .get(header::ACCESS_CONTROL_EXPOSE_HEADERS),
                (status == StatusCode::NO_CONTENT)
                    .then(|| HeaderValue::from_static("Retry-After"))
                    .as_ref(),
            );
        }
    }

    #[tokio::test]
    async fn read_marketplace_pages_and_quote_preserve_exact_amounts() {
        let (app, shared, _auth1, fize_sk, dir) = build_test_rpc("market_reads", true).await;
        let price = 9_007_199_254_740_993_u128;
        let pool_before = {
            let mut node = shared.write().await;
            for byte in [1, 2] {
                let dataset_id = Hash32::from([byte; 32]);
                node.chain.state.datasets.insert(
                    dataset_id,
                    DatasetListing {
                        dataset_id,
                        creator: AccountId::from(fize_sk.verifying_key().to_bytes()),
                        content_hash: Hash32::from([3; 32]),
                        price_swal: MicroSwal::new(price),
                        resource_kind: "context".into(),
                        listed_at_height: BlockHeight::ZERO,
                    },
                );
            }
            node.chain.state.amm.clone()
        };
        let read = |uri: String| {
            let app = app.clone();
            async move {
                let response = app
                    .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                let body = response.into_body().collect().await.unwrap().to_bytes();
                serde_json::from_slice::<serde_json::Value>(&body).unwrap()
            }
        };
        let first = read("/v1/marketplace/listings?limit=1".into()).await;
        assert_eq!(first["listings"][0]["price_swal"], price.to_string());
        let cursor = first["next_cursor"].as_str().unwrap();
        let second = read(format!("/v1/marketplace/listings?limit=1&after={cursor}")).await;
        assert_ne!(
            first["listings"][0]["dataset_id"],
            second["listings"][0]["dataset_id"]
        );
        assert!(second["next_cursor"].is_null());

        let amount = 100 * SWAL_UNIT;
        let quote = read(format!(
            "/v1/amm/quote?direction=SwalToUsdc&amount_in={amount}"
        ))
        .await;
        assert_eq!(quote["amount_in"], amount.to_string());
        assert!(
            quote["amount_out"]
                .as_str()
                .unwrap()
                .parse::<u128>()
                .unwrap()
                > 0
        );
        assert_eq!(shared.read().await.chain.state.amm, pool_before);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn block_summary_endpoints_return_genesis_and_missing_height() {
        let (app, _shared, _auth1, _fize_sk, dir) = build_test_rpc("fase1_cors_reads", true).await;

        // 2. GET /v1/blocks/latest & /v1/blocks/0 & 404 on missing height
        let latest = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/blocks/latest")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(latest.status(), StatusCode::OK);
        let latest_bytes = latest.into_body().collect().await.unwrap().to_bytes();
        let latest_block: BlockSummaryResponse = serde_json::from_slice(&latest_bytes).unwrap();
        assert_eq!(latest_block.height, BlockHeight::ZERO);

        let missing = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/blocks/9999")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cross_sdk_js_ed25519_attestation_commits_on_rpc() {
        let (app, shared, _auth1, _fize_sk, dir) = build_test_rpc("fase1_js_vector", true).await;

        // Exact wire JSON produced by `@swal/chain-client` (`signer.ts`) with seed `[20u8; 32]`,
        // chain_id `202603`, nonce `0`, AppSource::Fize.
        let js_signed_tx_json = include_str!("../client/test/attest-event.json");

        let resp = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/tx")
                    .header("content-type", "application/json")
                    .body(Body::from(js_signed_tx_json))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let node = shared.read().await;
        assert_eq!(node.chain.height(), BlockHeight::new(1));
        assert!(node.chain.verify_chain().is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    fn admission_sender(seed: u8) -> AccountId {
        AccountId(
            SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .to_bytes(),
        )
    }

    #[test]
    fn tx_admission_limits_per_sender_and_recovers_after_window() {
        let mut limiter = TxAdmissionLimiter::new(TxAdmissionConfig::new(2, 100, 60, 1024, 1024));
        let alice = admission_sender(41);
        let bob = admission_sender(42);

        assert!(limiter.check_and_record(alice, 1_000).is_ok());
        assert!(limiter.check_and_record(alice, 1_001).is_ok());
        assert_eq!(limiter.check_and_record(alice, 1_002), Err(58));
        // A different sender has its own budget in the same window.
        assert!(limiter.check_and_record(bob, 1_002).is_ok());
        // Once Alice's fixed window (anchored at 1000) expires, she is admitted again.
        assert!(limiter.check_and_record(alice, 1_060).is_ok());
    }

    #[test]
    fn tx_admission_global_cap_bounds_sybil_senders() {
        let mut limiter = TxAdmissionLimiter::new(TxAdmissionConfig::new(100, 2, 60, 1024, 1024));

        assert!(
            limiter
                .check_and_record(admission_sender(41), 1_000)
                .is_ok()
        );
        assert!(
            limiter
                .check_and_record(admission_sender(42), 1_000)
                .is_ok()
        );
        let retry_after = limiter
            .check_and_record(admission_sender(43), 1_000)
            .unwrap_err();
        assert_eq!(retry_after, 60);
        assert_eq!(limiter.tracked_senders(), 2);
    }

    #[test]
    fn tx_admission_memory_bounded_and_fail_closed_when_full() {
        let mut limiter = TxAdmissionLimiter::new(TxAdmissionConfig::new(10, 100, 60, 2, 1024));
        let alice = admission_sender(41);
        let bob = admission_sender(42);
        let carol = admission_sender(43);

        assert!(limiter.check_and_record(alice, 1_000).is_ok());
        assert!(limiter.check_and_record(bob, 1_000).is_ok());
        // Table full of unexpired senders: a new sender is denied, nobody is evicted
        // (fail-closed), and tracked memory stays at the cap.
        assert_eq!(limiter.check_and_record(carol, 1_000), Err(60));
        assert_eq!(limiter.tracked_senders(), 2);
        assert!(limiter.check_and_record(alice, 1_001).is_ok());
        // After the window expires, stale entries are pruned and Carol is admitted.
        assert!(limiter.check_and_record(carol, 1_060).is_ok());
        assert_eq!(limiter.tracked_senders(), 1);
    }

    #[test]
    fn tx_admission_config_defaults_and_positive_parse_fallback() {
        let default = TxAdmissionConfig::default();
        assert_eq!(
            default.max_per_sender_per_window,
            DEFAULT_TX_MAX_PER_SENDER_PER_WINDOW
        );
        assert_eq!(
            default.max_global_per_window,
            DEFAULT_TX_MAX_GLOBAL_PER_WINDOW
        );
        assert_eq!(default.window_secs, DEFAULT_TX_ADMISSION_WINDOW_SECS);
        assert_eq!(default.max_tracked_senders, DEFAULT_TX_MAX_TRACKED_SENDERS);
        assert_eq!(default.max_offline_queue, DEFAULT_TX_MAX_OFFLINE_QUEUE);
        // Zero fields sanitize to the documented defaults (never "unlimited").
        assert_eq!(TxAdmissionConfig::new(0, 0, 0, 0, 0), default);
        // Oversized values clamp to the hard ceilings (never "unlimited").
        let clamped = TxAdmissionConfig::new(u32::MAX, u32::MAX, u64::MAX, usize::MAX, usize::MAX);
        assert_eq!(
            clamped.max_per_sender_per_window,
            MAX_TX_MAX_PER_SENDER_PER_WINDOW
        );
        assert_eq!(clamped.max_global_per_window, MAX_TX_MAX_GLOBAL_PER_WINDOW);
        assert_eq!(clamped.window_secs, MAX_TX_ADMISSION_WINDOW_SECS);
        assert_eq!(clamped.max_tracked_senders, MAX_TX_MAX_TRACKED_SENDERS);
        assert_eq!(clamped.max_offline_queue, MAX_TX_MAX_OFFLINE_QUEUE);
        // Missing/invalid/zero/non-positive env values fall back to the restrictive default.
        assert_eq!(parse_positive_u64(None, 7), 7);
        assert_eq!(parse_positive_u64(Some("0"), 7), 7);
        assert_eq!(parse_positive_u64(Some("bogus"), 7), 7);
        assert_eq!(parse_positive_u64(Some("-3"), 7), 7);
        assert_eq!(parse_positive_u64(Some(" 12 "), 7), 12);
    }

    #[tokio::test]
    async fn rpc_tx_admission_returns_429_with_retry_after_and_no_mutation() {
        let config = TxAdmissionConfig::new(2, 100, 60, 1024, 1024);
        let (app, shared, _auth, fize_sk, dir) =
            build_test_rpc_with_admission("admission_429", true, config).await;

        let labels: [&[u8]; 2] = [b"batch-0", b"batch-1"];
        for nonce in 0..2u64 {
            let tx = UnverifiedTx::sign_ed25519(
                RPC_CHAIN_ID,
                &fize_sk,
                Nonce::new(nonce),
                TxPayload::AttestEvent {
                    app: AppSource::Fize,
                    batch_hash: sha256_domain(
                        b"RPC_ADMISSION",
                        &[labels[usize::try_from(nonce).unwrap()]],
                    ),
                    record_count: 1,
                    event_timestamp: 1_700_000_100 + nonce,
                },
            );
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/v1/tx")
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&tx).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        }

        // Third valid submission in the same window: denied before preview/commit.
        let denied_tx = UnverifiedTx::sign_ed25519(
            RPC_CHAIN_ID,
            &fize_sk,
            Nonce::new(2),
            TxPayload::AttestEvent {
                app: AppSource::Fize,
                batch_hash: sha256_domain(b"RPC_ADMISSION", &[b"batch-2"]),
                record_count: 1,
                event_timestamp: 1_700_000_102,
            },
        );
        let resp = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/tx")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&denied_tx).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        let retry_after: u64 = resp
            .headers()
            .get(header::RETRY_AFTER)
            .expect("429 must carry Retry-After")
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!((1..=60).contains(&retry_after));
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let parsed: ErrorResponse = serde_json::from_slice(&bytes).unwrap();
        assert!(parsed.error.contains("admission"));

        let node = shared.read().await;
        assert_eq!(node.chain.height(), BlockHeight::new(2));
        assert_eq!(node.chain.state.attestations.len(), 2);
        assert!(node.transport.lock().await.offline_queue().is_empty());
        assert!(node.chain.verify_chain().is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn map_error_redacts_internal_details_for_5xx() {
        let (status, body) = map_error(&SwalError::StorageIo(
            "open /home/operator/secret-path/wal.jsonl: permission denied".into(),
        ));
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body.0.error, "storage unavailable");
        assert!(!body.0.error.contains("secret-path"));

        let (status, body) = map_error(&SwalError::TransportError(
            "dial wss://relay.internal.example:8443 refused".into(),
        ));
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body.0.error, "transport unavailable");
        assert!(!body.0.error.contains("relay.internal"));

        let (status, body) = map_error(&SwalError::ChainCorruption {
            height: 3,
            reason: "internal detail at /srv/swal/state.db".into(),
        });
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body.0.error, "internal server error");
        assert!(!body.0.error.contains("state.db"));
    }

    #[tokio::test]
    async fn rpc_tx_offline_queue_full_returns_429_without_growing_queue() {
        let config = TxAdmissionConfig::new(30, 300, 60, 1024, 1);
        let (app, shared, _auth, fize_sk, dir) =
            build_test_rpc_with_admission("admission_queue_full", false, config).await;

        {
            let node = shared.write().await;
            let prefill = UnverifiedTx::sign_ed25519(
                RPC_CHAIN_ID,
                &fize_sk,
                Nonce::new(0),
                TxPayload::AttestEvent {
                    app: AppSource::Shelf,
                    batch_hash: sha256_domain(b"RPC_QUEUE_FULL", &[b"prefill"]),
                    record_count: 1,
                    event_timestamp: 1_700_000_200,
                },
            );
            let mut transport = node.transport.lock().await;
            assert!(transport.enqueue_offline(RPC_CHAIN_ID, prefill).unwrap());
            assert_eq!(transport.offline_queue().len(), 1);
        }

        // A distinct valid tx (chain nonce still 0 while degraded) hits the queue cap.
        let tx = UnverifiedTx::sign_ed25519(
            RPC_CHAIN_ID,
            &fize_sk,
            Nonce::new(0),
            TxPayload::AttestEvent {
                app: AppSource::Shelf,
                batch_hash: sha256_domain(b"RPC_QUEUE_FULL", &[b"overflow"]),
                record_count: 1,
                event_timestamp: 1_700_000_201,
            },
        );
        let resp = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/tx")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&tx).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().contains_key(header::RETRY_AFTER));

        let node = shared.read().await;
        assert_eq!(node.transport.lock().await.offline_queue().len(), 1);
        assert_eq!(node.chain.height(), BlockHeight::ZERO);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn offline_queue_cap_enforced_at_common_insertion_for_direct_consumers() {
        // No HTTP involved: the queue cap itself must bound a direct Rust
        // consumer (transport.enqueue_offline / broadcast_tx fallback fail
        // closed with OfflineQueueFull once at cap).
        let (_app, shared, _auth, fize_sk, dir) =
            build_test_rpc("offline_queue_cap_direct", false).await;
        let make_tx = |tag: &[u8]| {
            UnverifiedTx::sign_ed25519(
                RPC_CHAIN_ID,
                &fize_sk,
                Nonce::new(0),
                TxPayload::AttestEvent {
                    app: AppSource::Shelf,
                    batch_hash: sha256_domain(b"RPC_QUEUE_CAP_DIRECT", &[tag]),
                    record_count: 1,
                    event_timestamp: 1_700_000_300,
                },
            )
        };
        let node = shared.write().await;
        let mut transport = node.transport.lock().await;
        transport.offline_queue_mut().set_max_len(1);
        assert!(
            transport
                .enqueue_offline(RPC_CHAIN_ID, make_tx(b"first"))
                .unwrap()
        );
        // A duplicate of the queued tx still deduplicates, even at cap.
        assert!(
            !transport
                .enqueue_offline(RPC_CHAIN_ID, make_tx(b"first"))
                .unwrap()
        );
        // A distinct tx beyond the cap fails closed and does not grow.
        let err = transport
            .enqueue_offline(RPC_CHAIN_ID, make_tx(b"second"))
            .unwrap_err();
        assert!(matches!(err, SwalError::OfflineQueueFull));
        assert_eq!(transport.offline_queue().len(), 1);
        drop(transport);
        drop(node);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn readyz_returns_generic_reason_on_chain_verification_failure() {
        let (app, shared, _auth, _fize, dir) = build_test_rpc("readyz_generic", true).await;
        {
            let mut node = shared.write().await;
            node.chain.blocks[0].header.state_root = Hash32::ZERO;
        }
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let ready: ReadyResponse = serde_json::from_slice(&bytes).unwrap();
        assert!(!ready.ready);
        // Generic body only: internal verification detail goes to the log.
        assert_eq!(ready.reason.as_deref(), Some("chain verification failed"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn readyz_latency_stays_flat_across_chain_heights_and_does_not_stall_post_tx() {
        use std::time::{Duration, Instant};

        let (app, shared, auth1, fize_sk, dir) = build_test_rpc("readyz_o1_latency", true).await;
        let mut next_nonce: u64 = 0;

        let make_attest_tx = |nonce: u64| {
            UnverifiedTx::sign_ed25519(
                RPC_CHAIN_ID,
                &fize_sk,
                Nonce::new(nonce),
                TxPayload::AttestEvent {
                    app: AppSource::Fize,
                    batch_hash: sha256_domain(b"READYZ_O1_BENCH", &[&nonce.to_le_bytes()]),
                    record_count: 1,
                    event_timestamp: 1_700_000_000 + nonce,
                },
            )
        };

        let mut samples: Vec<(u64, Duration)> = Vec::new();
        for target_height in [10u64, 100, 500] {
            {
                let mut node = shared.write().await;
                while node.chain.height().get() < target_height {
                    let tx = make_attest_tx(next_nonce);
                    let ts = 1_700_000_001 + next_nonce;
                    node.chain.produce_block(&auth1, ts, vec![tx]).unwrap();
                    next_nonce += 1;
                }
            }

            // Warm-up probe and correctness check at this height.
            let warm = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/readyz")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(warm.status(), StatusCode::OK);
            let warm_bytes = warm.into_body().collect().await.unwrap().to_bytes();
            let warm_ready: ReadyResponse = serde_json::from_slice(&warm_bytes).unwrap();
            assert!(warm_ready.ready);
            assert_eq!(warm_ready.height, BlockHeight::new(target_height));

            const PROBES: u32 = 5;
            let start = Instant::now();
            for _ in 0..PROBES {
                let resp = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .uri("/readyz")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
            }
            let avg = start.elapsed() / PROBES;
            samples.push((target_height, avg));
        }

        let (_, avg_10) = samples[0];
        let (_, avg_500) = samples[2];
        // O(1) head verification avoids O(N^2) full-chain replay: even in debug
        // builds at 500 blocks, each probe stays fast and nowhere near the
        // ~2500x quadratic blowup of full replay.
        assert!(
            avg_500 < Duration::from_millis(50),
            "readyz at 500 blocks took {avg_500:?} (expected < 50ms); samples={samples:?}"
        );
        assert!(
            avg_500 <= avg_10 * 25 + Duration::from_millis(10),
            "readyz latency grew disproportionately from 10 blocks ({avg_10:?}) to 500 blocks ({avg_500:?})"
        );

        // Concurrent GET /readyz probes at height 500 must not stall POST /v1/tx.
        let tx_500 = make_attest_tx(next_nonce);
        let tx_body = serde_json::to_vec(&tx_500).unwrap();
        let concurrent_start = Instant::now();

        let mut ready_handles = Vec::new();
        for _ in 0..10 {
            let router = app.clone();
            ready_handles.push(tokio::spawn(async move {
                let resp = router
                    .oneshot(
                        Request::builder()
                            .uri("/readyz")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
            }));
        }

        let post_router = app.clone();
        let post_handle = tokio::spawn(async move {
            let resp = post_router
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/v1/tx")
                        .header("content-type", "application/json")
                        .body(Body::from(tx_body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            let submitted: TxSubmitResponse = serde_json::from_slice(&bytes).unwrap();
            assert!(!submitted.queued);
            assert_eq!(submitted.height, Some(BlockHeight::new(501)));
        });

        for handle in ready_handles {
            handle.await.unwrap();
        }
        post_handle.await.unwrap();

        let concurrent_elapsed = concurrent_start.elapsed();
        assert!(
            concurrent_elapsed < Duration::from_secs(2),
            "concurrent readyz + POST /v1/tx stalled for {concurrent_elapsed:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn amm_quote_rejects_non_decimal_and_out_of_range_amounts() {
        let (app, _shared, _auth, _fize, dir) = build_test_rpc("amm_amounts", true).await;
        for amount_in in [
            "-1",
            "+1",
            "",
            "1.5",
            " 1",
            "340282366920938463463374607431768211456",
            "0",
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!(
                            "/v1/amm/quote?direction=SwalToUsdc&amount_in={}",
                            percent_encode_amount(amount_in)
                        ))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "amount_in={amount_in:?} must be rejected"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    fn percent_encode_amount(value: &str) -> String {
        value
            .replace('%', "%25")
            .replace('+', "%2B")
            .replace(' ', "%20")
    }

    #[tokio::test]
    async fn test_rpc_governance_replay_returns_409_and_expired_returns_400() {
        let (app, shared, auth1, fize_sk, dir) = build_test_rpc("gov_replay_409", true).await;
        let auth2 = SigningKey::from_bytes(&[2u8; 32]);
        let attacker = SigningKey::from_bytes(&[99u8; 32]);
        let target = AccountId(fize_sk.verifying_key().to_bytes());
        let work_proof = sha256_domain(b"RPC_GOV", &[b"work-proof-1"]);
        let delta = BasisPoints::new(100).unwrap();
        let zero_reward = MicroSwal::ZERO;
        let expires = BlockHeight::new(20);

        let msg = crate::crypto::governance_action_message(
            RPC_CHAIN_ID,
            b"CREDIT_VERIFIED_WORK",
            1,
            expires,
            &[
                target.as_bytes(),
                &delta.get().to_le_bytes(),
                &zero_reward.get().to_le_bytes(),
                work_proof.as_bytes(),
            ],
        );
        let payload = TxPayload::CreditVerifiedWork {
            target,
            karma_delta: delta,
            base_reward_swal: zero_reward,
            work_proof_hash: work_proof,
            governance_nonce: 1,
            expires_at_height: expires,
            approvals: vec![
                crate::governance::GovernanceApproval::sign_ed25519(&auth1, &msg),
                crate::governance::GovernanceApproval::sign_ed25519(&auth2, &msg),
            ],
        };

        // 1) Legitimate governance tx commits with HTTP 200.
        let tx1 = UnverifiedTx::sign_ed25519(RPC_CHAIN_ID, &auth1, Nonce::new(0), payload.clone());
        let resp1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/tx")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&tx1).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);
        let karma_after_1 = shared.read().await.chain.account(&target).karma;
        assert_eq!(karma_after_1.get(), 1_100);

        // 2) Unprivileged attacker replays identical payload & approvals -> HTTP 409 Conflict.
        let tx_replay = UnverifiedTx::sign_ed25519(RPC_CHAIN_ID, &attacker, Nonce::new(0), payload);
        let resp2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/tx")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&tx_replay).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::CONFLICT);
        assert_eq!(
            shared.read().await.chain.account(&target).karma,
            karma_after_1
        );

        // 3) Reusing the same work_proof_hash under a fresh governance_nonce -> HTTP 409 Conflict.
        let msg_dup_wp = crate::crypto::governance_action_message(
            RPC_CHAIN_ID,
            b"CREDIT_VERIFIED_WORK",
            2,
            expires,
            &[
                target.as_bytes(),
                &delta.get().to_le_bytes(),
                &zero_reward.get().to_le_bytes(),
                work_proof.as_bytes(),
            ],
        );
        let tx_dup_wp = UnverifiedTx::sign_ed25519(
            RPC_CHAIN_ID,
            &auth1,
            Nonce::new(1),
            TxPayload::CreditVerifiedWork {
                target,
                karma_delta: delta,
                base_reward_swal: zero_reward,
                work_proof_hash: work_proof,
                governance_nonce: 2,
                expires_at_height: expires,
                approvals: vec![
                    crate::governance::GovernanceApproval::sign_ed25519(&auth1, &msg_dup_wp),
                    crate::governance::GovernanceApproval::sign_ed25519(&auth2, &msg_dup_wp),
                ],
            },
        );
        let resp3 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/tx")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&tx_dup_wp).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp3.status(), StatusCode::CONFLICT);

        // 4) Expired governance action (expires_at_height = 1 < next_height = 2) -> HTTP 400.
        let expired_op = AccountId([55u8; 32]);
        let msg_exp = crate::crypto::governance_action_message(
            RPC_CHAIN_ID,
            b"REGISTER_OPERATOR",
            3,
            BlockHeight::new(1),
            &[expired_op.as_bytes()],
        );
        let tx_exp = UnverifiedTx::sign_ed25519(
            RPC_CHAIN_ID,
            &auth1,
            Nonce::new(1),
            TxPayload::RegisterOperator {
                operator: expired_op,
                governance_nonce: 3,
                expires_at_height: BlockHeight::new(1),
                approvals: vec![
                    crate::governance::GovernanceApproval::sign_ed25519(&auth1, &msg_exp),
                    crate::governance::GovernanceApproval::sign_ed25519(&auth2, &msg_exp),
                ],
            },
        );
        let resp4 = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/tx")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&tx_exp).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp4.status(), StatusCode::BAD_REQUEST);

        let _ = fs::remove_dir_all(&dir);
    }

    #[derive(Debug)]
    struct BlockingBroadcastChannel {
        started: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    impl TransportChannel for BlockingBroadcastChannel {
        fn kind(&self) -> TransportKind {
            TransportKind::PrimaryEdgeMesh
        }

        fn is_available(&self) -> bool {
            true
        }

        async fn send_tx(
            &mut self,
            _chain_id: ChainId,
            _tx: &UnverifiedTx,
        ) -> Result<(), SwalError> {
            Ok(())
        }

        async fn broadcast_block(&mut self, _block: &SealedBlock) -> Result<(), SwalError> {
            self.started.notify_one();
            self.release.notified().await;
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reads_return_immediately_while_post_tx_awaits_broadcast_block() {
        use std::time::Duration;

        let dir = temp_dir("delayed_broadcast_reads");
        let auth1 = SigningKey::from_bytes(&[1u8; 32]);
        let auth2 = SigningKey::from_bytes(&[2u8; 32]);
        let fize_sk = SigningKey::from_bytes(&[20u8; 32]);
        let fize_id = AccountId(fize_sk.verifying_key().to_bytes());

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
            RPC_CHAIN_ID,
            authorities,
            &auth1,
            1_700_000_000,
            vec![GenesisAccount {
                account_id: fize_id,
                swal_balance: MicroSwal::new(100_000 * SWAL_UNIT),
                usdc_balance: MicroUsdc::new(50_000 * SWAL_UNIT),
                karma: BasisPoints::ZERO_FEE_THRESHOLD,
                is_verified_operator: true,
                vesting: None,
            }],
            amm,
        )
        .unwrap();

        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let storage = WalFileStorage::open(&dir, 10).unwrap();
        let offline =
            OfflineTxQueue::open_persistent(dir.join("offline_queue.json"), RPC_CHAIN_ID).unwrap();
        let transport = ResilientTransport::new(
            BlockingBroadcastChannel {
                started: Arc::clone(&started),
                release: Arc::clone(&release),
            },
            WsRelayChannel::new(vec![("wss://relay.local".into(), true)], 100, 1_000),
            HttpBatchChannel::new(true),
            offline,
        );
        let node = SwalNode::init(chain, storage, transport, 5_000)
            .await
            .unwrap();
        let shared = Arc::new(RwLock::new(node));
        let app = build_router_with_config(
            RpcContext::new(Arc::clone(&shared), auth1),
            "",
            TxAdmissionConfig::default(),
        );

        let tx = UnverifiedTx::sign_ed25519(
            RPC_CHAIN_ID,
            &fize_sk,
            Nonce::new(0),
            TxPayload::AttestEvent {
                app: AppSource::Fize,
                batch_hash: sha256_domain(b"DELAYED_BCAST", &[b"tx-1"]),
                record_count: 5,
                event_timestamp: 1_700_000_010,
            },
        );

        let post_app = app.clone();
        let post_handle = tokio::spawn(async move {
            post_app
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/v1/tx")
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&tx).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap()
        });

        // Wait until POST /v1/tx is deterministically parked inside broadcast_block.
        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .expect("POST /v1/tx must reach broadcast_block");

        // While broadcast_block is blocked, GET /v1/blocks/latest, GET /v1/accounts/{id},
        // and GET /healthz must all return immediately without waiting for broadcast_block.
        let latest_resp = tokio::time::timeout(
            Duration::from_millis(100),
            app.clone().oneshot(
                Request::builder()
                    .uri("/v1/blocks/latest")
                    .body(Body::empty())
                    .unwrap(),
            ),
        )
        .await
        .expect("GET /v1/blocks/latest must not block on broadcast_block")
        .unwrap();
        assert_eq!(latest_resp.status(), StatusCode::OK);
        let latest_bytes = latest_resp.into_body().collect().await.unwrap().to_bytes();
        let latest: BlockSummaryResponse = serde_json::from_slice(&latest_bytes).unwrap();
        assert_eq!(latest.height, BlockHeight::new(1));

        let acc_resp = tokio::time::timeout(
            Duration::from_millis(100),
            app.clone().oneshot(
                Request::builder()
                    .uri(format!("/v1/accounts/{fize_id}"))
                    .body(Body::empty())
                    .unwrap(),
            ),
        )
        .await
        .expect("GET /v1/accounts/{id} must not block on broadcast_block")
        .unwrap();
        assert_eq!(acc_resp.status(), StatusCode::OK);
        let acc_bytes = acc_resp.into_body().collect().await.unwrap().to_bytes();
        let acc: AccountResponse = serde_json::from_slice(&acc_bytes).unwrap();
        assert_eq!(acc.nonce, Nonce::new(1));

        let health_resp = tokio::time::timeout(
            Duration::from_millis(100),
            app.clone().oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            ),
        )
        .await
        .expect("GET /healthz must not block on broadcast_block")
        .unwrap();
        assert_eq!(health_resp.status(), StatusCode::OK);

        // Release broadcast_block and verify POST /v1/tx completes cleanly.
        release.notify_one();
        let post_resp = tokio::time::timeout(Duration::from_secs(2), post_handle)
            .await
            .expect("POST /v1/tx must finish after broadcast_block releases")
            .unwrap();
        assert_eq!(post_resp.status(), StatusCode::OK);
        let post_bytes = post_resp.into_body().collect().await.unwrap().to_bytes();
        let submitted: TxSubmitResponse = serde_json::from_slice(&post_bytes).unwrap();
        assert!(!submitted.queued);
        assert_eq!(submitted.height, Some(BlockHeight::new(1)));
        assert_eq!(submitted.transport, Some(TransportKind::PrimaryEdgeMesh));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wal_append_failure_propagates_to_degraded_read_only_without_in_memory_commit() {
        let (app, shared, _auth, fize_sk, dir) = build_test_rpc("wal_fail_readonly", true).await;

        // Replace wal.jsonl with a directory so appending fails with an I/O error.
        let wal_path = {
            let node = shared.read().await;
            node.storage.wal_path()
        };
        fs::remove_file(&wal_path).unwrap();
        fs::create_dir(&wal_path).unwrap();

        let tx = UnverifiedTx::sign_ed25519(
            RPC_CHAIN_ID,
            &fize_sk,
            Nonce::new(0),
            TxPayload::AttestEvent {
                app: AppSource::Fize,
                batch_hash: sha256_domain(b"WAL_FAIL", &[b"tx-fail"]),
                record_count: 1,
                event_timestamp: 1_700_000_010,
            },
        );
        let resp = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/tx")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&tx).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        // Crash durability: failed WAL write must transition to DegradedReadOnly
        // and MUST NOT commit the block in memory.
        let node = shared.read().await;
        assert_eq!(node.storage.mode(), StorageMode::DegradedReadOnly);
        assert_eq!(node.chain.height(), BlockHeight::ZERO);
        assert_eq!(node.health_report().mode, NodeMode::DegradedStorage);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn periodic_snapshot_interval_persists_valid_single_pass_snapshot_under_post_tx() {
        let dir = temp_dir("periodic_snapshot_10");
        let auth1 = SigningKey::from_bytes(&[1u8; 32]);
        let auth2 = SigningKey::from_bytes(&[2u8; 32]);
        let fize_sk = SigningKey::from_bytes(&[20u8; 32]);
        let fize_id = AccountId(fize_sk.verifying_key().to_bytes());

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
        let genesis_chain = SwalChain::new_genesis(
            RPC_CHAIN_ID,
            authorities,
            &auth1,
            1_700_000_000,
            vec![GenesisAccount {
                account_id: fize_id,
                swal_balance: MicroSwal::new(100_000 * SWAL_UNIT),
                usdc_balance: MicroUsdc::new(50_000 * SWAL_UNIT),
                karma: BasisPoints::ZERO_FEE_THRESHOLD,
                is_verified_operator: true,
                vesting: None,
            }],
            amm,
        )
        .unwrap();

        let storage = WalFileStorage::open(&dir, 10).unwrap();
        let offline =
            OfflineTxQueue::open_persistent(dir.join("offline_queue.json"), RPC_CHAIN_ID).unwrap();
        let transport = ResilientTransport::new(
            EdgeMeshChannel::new(true),
            WsRelayChannel::new(vec![("wss://relay.local".into(), true)], 100, 1_000),
            HttpBatchChannel::new(true),
            offline,
        );
        let node = SwalNode::init(genesis_chain.clone(), storage, transport, 5_000)
            .await
            .unwrap();
        let shared = Arc::new(RwLock::new(node));
        let app = build_router_with_config(
            RpcContext::new(Arc::clone(&shared), auth1),
            "",
            TxAdmissionConfig::new(100, 100, 60, 1024, 1024),
        );

        // Submit 12 consecutive transactions crossing DEFAULT_SNAPSHOT_INTERVAL = 10.
        for nonce in 0..12u64 {
            let tx = UnverifiedTx::sign_ed25519(
                RPC_CHAIN_ID,
                &fize_sk,
                Nonce::new(nonce),
                TxPayload::AttestEvent {
                    app: AppSource::Fize,
                    batch_hash: sha256_domain(b"PERIODIC_SNAP", &[&nonce.to_le_bytes()]),
                    record_count: 1,
                    event_timestamp: 1_700_000_010 + nonce,
                },
            );
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/v1/tx")
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&tx).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        }

        // Verify snapshot at height 10 exists, passes checksum verification, and recovers cleanly.
        let snap10_path = {
            let node = shared.read().await;
            assert_eq!(node.chain.height(), BlockHeight::new(12));
            node.storage.snapshot_path(BlockHeight::new(10))
        };
        let snap_bytes = fs::read(&snap10_path).expect("snapshot at height 10 must exist");
        let snap: crate::storage::StateSnapshot = serde_json::from_slice(&snap_bytes).unwrap();
        assert_eq!(snap.height, BlockHeight::new(10));
        assert!(snap.verify_checksum().is_ok());

        let mut recovery_storage = WalFileStorage::open(&dir, 10).unwrap();
        let (recovered, report) = recovery_storage.recover_or_init(genesis_chain).unwrap();
        let report = report.unwrap();
        assert_eq!(report.recovered_height, BlockHeight::new(12));
        assert_eq!(report.used_snapshot_height, Some(BlockHeight::new(10)));
        assert!(recovered.verify_chain().is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    /// A client that disconnects mid-request drops the handler future. The block may
    /// already be in the WAL by then, so memory must still catch up; otherwise the
    /// next transaction would write a second block at the same height.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_post_tx_never_leaves_the_wal_ahead_of_memory() {
        use std::future::Future;
        use std::task::{Context, Poll, Waker};
        use std::time::Duration;

        let (app, shared, _auth, fize_sk, dir) = build_test_rpc("cancelled_post", true).await;
        let wal_path = shared.read().await.storage.wal_path();
        let wal_lines = || fs::read_to_string(&wal_path).unwrap().lines().count();
        let post = |nonce: u64| {
            let tx = UnverifiedTx::sign_ed25519(
                RPC_CHAIN_ID,
                &fize_sk,
                Nonce::new(nonce),
                TxPayload::AttestEvent {
                    app: AppSource::Fize,
                    batch_hash: sha256_domain(b"CANCELLED", &[&nonce.to_le_bytes()]),
                    record_count: 1,
                    event_timestamp: 1_700_000_010 + nonce,
                },
            );
            app.clone().oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/tx")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&tx).unwrap()))
                    .unwrap(),
            )
        };

        // Poll by hand and stop as soon as the block reaches the WAL, then drop.
        let mut request = Box::pin(post(0));
        for _ in 0..100 {
            if wal_lines() == 2 {
                break;
            }
            let mut cx = Context::from_waker(Waker::noop());
            assert!(
                matches!(request.as_mut().poll(&mut cx), Poll::Pending),
                "request finished before it could be cancelled"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(wal_lines(), 2, "block 1 must be in the WAL");
        drop(request);

        tokio::time::timeout(Duration::from_secs(5), async {
            while shared.read().await.chain.height() != BlockHeight::new(1) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("memory must catch up with the WAL after a cancelled request");

        assert_eq!(post(1).await.unwrap().status(), StatusCode::OK);
        let node = shared.read().await;
        assert_eq!(node.chain.height(), BlockHeight::new(2));
        let wal = node.storage.load_wal_blocks().await.unwrap();
        let heights: Vec<u64> = wal.iter().map(|b| b.header.height.get()).collect();
        assert_eq!(heights, vec![0, 1, 2]);

        let _ = fs::remove_dir_all(&dir);
    }
}

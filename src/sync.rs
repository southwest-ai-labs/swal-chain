use std::collections::{BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::crypto::UnverifiedTx;
use crate::state::SealedBlock;
use crate::types::{ChainId, Hash32, SwalError};

/// Active transport tier in the P2P fallback chain.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportKind {
    /// Primary: direct P2P mesh (`@swal/edge-mesh` / WebRTC / QUIC).
    PrimaryEdgeMesh,
    /// Fallback 1: redundant multi-endpoint WebSocket relay with exponential backoff + jitter.
    FallbackWsRelay,
    /// Fallback 2: HTTP/JSON-RPC batch polling.
    FallbackHttpRpc,
    /// Fallback 3: local persistent store-and-forward offline queue (Fi'ze, Shelf, Gara-G).
    OfflineQueue,
}

/// Native Rust 2024 `Send`-safe async transport abstraction (zero `async-trait` macro).
pub trait TransportChannel: Send + Sync {
    fn kind(&self) -> TransportKind;
    fn is_available(&self) -> bool;
    fn send_tx(
        &mut self,
        chain_id: ChainId,
        tx: &UnverifiedTx,
    ) -> impl Future<Output = Result<(), SwalError>> + Send;
    fn broadcast_block(
        &mut self,
        block: &SealedBlock,
    ) -> impl Future<Output = Result<(), SwalError>> + Send;
}

/// Primary transport adapter (`@swal/edge-mesh` P2P channel).
#[derive(Debug, Clone)]
pub struct EdgeMeshChannel {
    pub online: bool,
    pub sent_txs: Vec<UnverifiedTx>,
    pub sent_blocks: Vec<Hash32>,
}

impl EdgeMeshChannel {
    #[must_use]
    pub const fn new(online: bool) -> Self {
        Self {
            online,
            sent_txs: Vec::new(),
            sent_blocks: Vec::new(),
        }
    }
}

impl TransportChannel for EdgeMeshChannel {
    fn kind(&self) -> TransportKind {
        TransportKind::PrimaryEdgeMesh
    }

    fn is_available(&self) -> bool {
        self.online
    }

    async fn send_tx(&mut self, _chain_id: ChainId, tx: &UnverifiedTx) -> Result<(), SwalError> {
        if !self.online {
            return Err(SwalError::TransportError(
                "edge-mesh P2P channel offline".into(),
            ));
        }
        self.sent_txs.push(tx.clone());
        Ok(())
    }

    async fn broadcast_block(&mut self, block: &SealedBlock) -> Result<(), SwalError> {
        if !self.online {
            return Err(SwalError::TransportError(
                "edge-mesh P2P channel offline".into(),
            ));
        }
        self.sent_blocks.push(block.hash);
        Ok(())
    }
}

/// Fallback 1: Redundant multi-endpoint WebSocket relay with deterministic
/// integer exponential backoff + jitter (zero floats).
#[derive(Debug, Clone)]
pub struct WsRelayChannel {
    pub endpoints: Vec<(String, bool)>,
    pub base_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub consecutive_failures: u32,
    pub sent_txs: Vec<UnverifiedTx>,
    pub sent_blocks: Vec<Hash32>,
}

impl WsRelayChannel {
    #[must_use]
    pub fn new(endpoints: Vec<(String, bool)>, base_backoff_ms: u64, max_backoff_ms: u64) -> Self {
        Self {
            endpoints,
            base_backoff_ms: base_backoff_ms.max(1),
            max_backoff_ms: max_backoff_ms.max(base_backoff_ms.max(1)),
            consecutive_failures: 0,
            sent_txs: Vec::new(),
            sent_blocks: Vec::new(),
        }
    }

    /// Computes deterministic exponential backoff + bounded integer jitter in milliseconds.
    #[must_use]
    pub fn next_backoff_ms(&self, jitter_seed: u64) -> u64 {
        let shift = self.consecutive_failures.min(16);
        let factor = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
        let exp = self
            .base_backoff_ms
            .saturating_mul(factor)
            .min(self.max_backoff_ms);
        let jitter_span = exp.checked_div(4).unwrap_or(0).max(1);
        let jitter = jitter_seed.checked_rem(jitter_span).unwrap_or(0);
        exp.saturating_add(jitter).min(self.max_backoff_ms)
    }

    fn has_healthy_endpoint(&self) -> bool {
        self.endpoints.iter().any(|(_, healthy)| *healthy)
    }
}

impl TransportChannel for WsRelayChannel {
    fn kind(&self) -> TransportKind {
        TransportKind::FallbackWsRelay
    }

    fn is_available(&self) -> bool {
        self.has_healthy_endpoint()
    }

    async fn send_tx(&mut self, _chain_id: ChainId, tx: &UnverifiedTx) -> Result<(), SwalError> {
        if !self.has_healthy_endpoint() {
            self.consecutive_failures = self.consecutive_failures.saturating_add(1);
            return Err(SwalError::TransportError(
                "all WebSocket relay endpoints unreachable".into(),
            ));
        }
        self.consecutive_failures = 0;
        self.sent_txs.push(tx.clone());
        Ok(())
    }

    async fn broadcast_block(&mut self, block: &SealedBlock) -> Result<(), SwalError> {
        if !self.has_healthy_endpoint() {
            self.consecutive_failures = self.consecutive_failures.saturating_add(1);
            return Err(SwalError::TransportError(
                "all WebSocket relay endpoints unreachable".into(),
            ));
        }
        self.consecutive_failures = 0;
        self.sent_blocks.push(block.hash);
        Ok(())
    }
}

/// Fallback 2: HTTP/JSON-RPC batch polling adapter.
#[derive(Debug, Clone)]
pub struct HttpBatchChannel {
    pub online: bool,
    pub sent_txs: Vec<UnverifiedTx>,
    pub sent_blocks: Vec<Hash32>,
}

impl HttpBatchChannel {
    #[must_use]
    pub const fn new(online: bool) -> Self {
        Self {
            online,
            sent_txs: Vec::new(),
            sent_blocks: Vec::new(),
        }
    }
}

impl TransportChannel for HttpBatchChannel {
    fn kind(&self) -> TransportKind {
        TransportKind::FallbackHttpRpc
    }

    fn is_available(&self) -> bool {
        self.online
    }

    async fn send_tx(&mut self, _chain_id: ChainId, tx: &UnverifiedTx) -> Result<(), SwalError> {
        if !self.online {
            return Err(SwalError::TransportError(
                "HTTP/JSON-RPC batch endpoint offline".into(),
            ));
        }
        self.sent_txs.push(tx.clone());
        Ok(())
    }

    async fn broadcast_block(&mut self, block: &SealedBlock) -> Result<(), SwalError> {
        if !self.online {
            return Err(SwalError::TransportError(
                "HTTP/JSON-RPC batch endpoint offline".into(),
            ));
        }
        self.sent_blocks.push(block.hash);
        Ok(())
    }
}

/// Default cap on distinct transactions held in the offline queue. The RPC
/// admission config (`SWAL_TX_MAX_OFFLINE_QUEUE`) can lower/raise it via
/// `set_max_len`; the cap lives HERE, at the common insertion point, so a
/// direct Rust consumer (`broadcast_tx` fallback, `enqueue_offline`) is
/// bounded too — not only the HTTP handler, which additionally pre-checks
/// to answer 429 + Retry-After.
pub const DEFAULT_OFFLINE_QUEUE_MAX_LEN: usize = 1024;
/// Hard ceiling for the offline queue length (bounds memory/disk growth).
pub const MAX_OFFLINE_QUEUE_MAX_LEN: usize = 65_536;

/// Fallback 3 (Offline-First for Fi'ze, Shelf, Gara-G):
/// Persistent store-and-forward queue with strict idempotent deduplication by
/// both `tx_hash` and `AttestEvent::batch_hash`.
#[derive(Debug, Clone)]
pub struct OfflineTxQueue {
    queue: VecDeque<UnverifiedTx>,
    seen_tx_hashes: BTreeSet<Hash32>,
    seen_batch_hashes: BTreeSet<Hash32>,
    persist_path: Option<PathBuf>,
    max_len: usize,
}

fn clamp_max_len(max_len: usize) -> usize {
    if max_len == 0 {
        DEFAULT_OFFLINE_QUEUE_MAX_LEN
    } else if max_len > MAX_OFFLINE_QUEUE_MAX_LEN {
        MAX_OFFLINE_QUEUE_MAX_LEN
    } else {
        max_len
    }
}

impl OfflineTxQueue {
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            queue: VecDeque::new(),
            seen_tx_hashes: BTreeSet::new(),
            seen_batch_hashes: BTreeSet::new(),
            persist_path: None,
            max_len: DEFAULT_OFFLINE_QUEUE_MAX_LEN,
        }
    }

    /// Sets the queue cap (0 falls back to the default, above the hard
    /// ceiling clamps). Returns `&mut Self` for chaining at construction.
    pub fn set_max_len(&mut self, max_len: usize) -> &mut Self {
        self.max_len = clamp_max_len(max_len);
        self
    }

    /// Applies `set_max_len` and returns the queue (builder form).
    #[must_use]
    pub fn with_max_len(mut self, max_len: usize) -> Self {
        self.max_len = clamp_max_len(max_len);
        self
    }

    #[must_use]
    pub fn max_len(&self) -> usize {
        self.max_len
    }

    pub fn open_persistent(path: impl AsRef<Path>, chain_id: ChainId) -> Result<Self, SwalError> {
        let path_buf = path.as_ref().to_path_buf();
        let mut q = Self {
            queue: VecDeque::new(),
            seen_tx_hashes: BTreeSet::new(),
            seen_batch_hashes: BTreeSet::new(),
            persist_path: Some(path_buf.clone()),
            max_len: DEFAULT_OFFLINE_QUEUE_MAX_LEN,
        };
        if path_buf.exists() {
            let raw = fs::read(&path_buf).map_err(|e| SwalError::StorageIo(e.to_string()))?;
            if !raw.is_empty() {
                let items: Vec<UnverifiedTx> = serde_json::from_slice(&raw)
                    .map_err(|e| SwalError::StorageIo(e.to_string()))?;
                for tx in items {
                    // Already-persisted entries load uncapped (they are not
                    // new growth); the cap then blocks further inserts
                    // until the queue drains below it.
                    let _ = q.enqueue_internal(chain_id, tx, false)?;
                }
            }
        }
        Ok(q)
    }

    /// Enqueues a transaction idempotently. Returns `true` if newly queued, `false` if deduplicated.
    /// Fails closed with `OfflineQueueFull` when the queue already holds
    /// `max_len` distinct transactions (a duplicate of a queued tx is still
    /// deduplicated, never an error).
    pub fn enqueue(&mut self, chain_id: ChainId, tx: UnverifiedTx) -> Result<bool, SwalError> {
        let added = self.enqueue_internal(chain_id, tx, true)?;
        if added {
            self.flush()?;
        }
        Ok(added)
    }

    fn enqueue_internal(
        &mut self,
        chain_id: ChainId,
        tx: UnverifiedTx,
        enforce_cap: bool,
    ) -> Result<bool, SwalError> {
        let tx_hash = tx.tx_hash(chain_id);
        if self.seen_tx_hashes.contains(&tx_hash) {
            return Ok(false);
        }
        if let Some(batch_hash) = tx.payload.attestation_batch_hash()
            && self.seen_batch_hashes.contains(&batch_hash)
        {
            return Ok(false);
        }
        if enforce_cap && self.queue.len() >= self.max_len {
            return Err(SwalError::OfflineQueueFull);
        }

        self.seen_tx_hashes.insert(tx_hash);
        if let Some(batch_hash) = tx.payload.attestation_batch_hash() {
            self.seen_batch_hashes.insert(batch_hash);
        }
        self.queue.push_back(tx);
        Ok(true)
    }

    /// Enqueues a transaction idempotently and flushes asynchronously via `tokio::task::spawn_blocking`.
    pub async fn enqueue_async(
        &mut self,
        chain_id: ChainId,
        tx: UnverifiedTx,
    ) -> Result<bool, SwalError> {
        let added = self.enqueue_internal(chain_id, tx, true)?;
        if added {
            self.flush_async().await?;
        }
        Ok(added)
    }

    async fn pop_front_async(&mut self) -> Result<Option<UnverifiedTx>, SwalError> {
        let item = self.queue.pop_front();
        if item.is_some() {
            self.flush_async().await?;
        }
        Ok(item)
    }

    /// Flushes the queue to disk with `fsync` (safe no-op for in-memory queues).
    pub fn flush(&self) -> Result<(), SwalError> {
        let Some(ref path) = self.persist_path else {
            return Ok(());
        };
        let items: Vec<&UnverifiedTx> = self.queue.iter().collect();
        let data = serde_json::to_vec(&items).map_err(|e| SwalError::StorageIo(e.to_string()))?;
        write_offline_queue_sync(path, &data)
    }

    /// Flushes the queue to disk with `fsync` on `tokio::task::spawn_blocking`
    /// (safe no-op for in-memory queues).
    pub async fn flush_async(&self) -> Result<(), SwalError> {
        let Some(ref path) = self.persist_path else {
            return Ok(());
        };
        let path = path.clone();
        let items: Vec<UnverifiedTx> = self.queue.iter().cloned().collect();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle
                .spawn_blocking(move || {
                    let data = serde_json::to_vec(&items)
                        .map_err(|e| SwalError::StorageIo(e.to_string()))?;
                    write_offline_queue_sync(&path, &data)
                })
                .await
                .map_err(|e| {
                    SwalError::StorageIo(format!("blocking offline queue flush failed: {e}"))
                })??;
        } else {
            let data =
                serde_json::to_vec(&items).map_err(|e| SwalError::StorageIo(e.to_string()))?;
            write_offline_queue_sync(&path, &data)?;
        }
        Ok(())
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

/// Multi-tier resilient transport router:
/// `PrimaryEdgeMesh -> FallbackWsRelay -> FallbackHttpRpc -> OfflineQueue`.
#[derive(Debug, Clone)]
pub struct ResilientTransport<P, R, H> {
    pub primary: P,
    pub ws_relay: R,
    pub http_rpc: H,
    pub offline_queue: OfflineTxQueue,
    active_transport: TransportKind,
}

impl<P, R, H> ResilientTransport<P, R, H>
where
    P: TransportChannel,
    R: TransportChannel,
    H: TransportChannel,
{
    #[must_use]
    pub const fn new(primary: P, ws_relay: R, http_rpc: H, offline_queue: OfflineTxQueue) -> Self {
        Self {
            primary,
            ws_relay,
            http_rpc,
            offline_queue,
            active_transport: TransportKind::PrimaryEdgeMesh,
        }
    }

    #[must_use]
    pub const fn active_transport(&self) -> TransportKind {
        self.active_transport
    }

    #[must_use]
    pub const fn offline_queue(&self) -> &OfflineTxQueue {
        &self.offline_queue
    }

    /// Mutable access so configuration (e.g. RPC admission) can sync the
    /// queue cap into the queue itself before inserting.
    #[must_use]
    pub fn offline_queue_mut(&mut self) -> &mut OfflineTxQueue {
        &mut self.offline_queue
    }

    /// Returns true if the primary P2P mesh is unavailable or the router is on a fallback tier.
    #[must_use]
    pub fn is_degraded(&self) -> bool {
        !self.primary.is_available()
            || self.active_transport != TransportKind::PrimaryEdgeMesh
            || !self.offline_queue.is_empty()
    }

    async fn try_send_remote(
        &mut self,
        chain_id: ChainId,
        tx: &UnverifiedTx,
    ) -> Result<TransportKind, SwalError> {
        if self.primary.send_tx(chain_id, tx).await.is_ok() {
            self.active_transport = TransportKind::PrimaryEdgeMesh;
            return Ok(TransportKind::PrimaryEdgeMesh);
        }
        if self.ws_relay.send_tx(chain_id, tx).await.is_ok() {
            self.active_transport = TransportKind::FallbackWsRelay;
            return Ok(TransportKind::FallbackWsRelay);
        }
        if self.http_rpc.send_tx(chain_id, tx).await.is_ok() {
            self.active_transport = TransportKind::FallbackHttpRpc;
            return Ok(TransportKind::FallbackHttpRpc);
        }
        self.active_transport = TransportKind::OfflineQueue;
        Err(SwalError::TransportError(
            "all remote transport tiers unavailable".into(),
        ))
    }

    /// Sends a transaction through the fallback chain, storing idempotently in `OfflineTxQueue`
    /// if all remote channels are unavailable.
    pub async fn broadcast_tx(
        &mut self,
        chain_id: ChainId,
        tx: UnverifiedTx,
    ) -> Result<TransportKind, SwalError> {
        match self.try_send_remote(chain_id, &tx).await {
            Ok(kind) => Ok(kind),
            Err(_) => {
                self.offline_queue.enqueue_async(chain_id, tx).await?;
                self.active_transport = TransportKind::OfflineQueue;
                Ok(TransportKind::OfflineQueue)
            }
        }
    }

    /// Directly enqueues a validated transaction in the persistent offline queue.
    pub fn enqueue_offline(
        &mut self,
        chain_id: ChainId,
        tx: UnverifiedTx,
    ) -> Result<bool, SwalError> {
        let added = self.offline_queue.enqueue(chain_id, tx)?;
        self.active_transport = TransportKind::OfflineQueue;
        Ok(added)
    }

    /// Directly enqueues a validated transaction in the persistent offline queue,
    /// offloading disk flush + `fsync` to `tokio::task::spawn_blocking`.
    pub async fn enqueue_offline_async(
        &mut self,
        chain_id: ChainId,
        tx: UnverifiedTx,
    ) -> Result<bool, SwalError> {
        let added = self.offline_queue.enqueue_async(chain_id, tx).await?;
        self.active_transport = TransportKind::OfflineQueue;
        Ok(added)
    }

    /// Automatically drains queued offline transactions once any remote tier recovers.
    /// Returns the number of transactions successfully forwarded.
    pub async fn drain_offline_queue(&mut self, chain_id: ChainId) -> Result<usize, SwalError> {
        let mut drained: usize = 0;
        while let Some(front) = self.offline_queue.queue.front().cloned() {
            if self.try_send_remote(chain_id, &front).await.is_ok() {
                let _ = self.offline_queue.pop_front_async().await?;
                drained = drained.saturating_add(1);
            } else {
                break;
            }
        }
        Ok(drained)
    }

    /// Broadcasts a sealed block across available remote tiers.
    pub async fn broadcast_block(
        &mut self,
        block: &SealedBlock,
    ) -> Result<TransportKind, SwalError> {
        if self.primary.broadcast_block(block).await.is_ok() {
            self.active_transport = TransportKind::PrimaryEdgeMesh;
            return Ok(TransportKind::PrimaryEdgeMesh);
        }
        if self.ws_relay.broadcast_block(block).await.is_ok() {
            self.active_transport = TransportKind::FallbackWsRelay;
            return Ok(TransportKind::FallbackWsRelay);
        }
        if self.http_rpc.broadcast_block(block).await.is_ok() {
            self.active_transport = TransportKind::FallbackHttpRpc;
            return Ok(TransportKind::FallbackHttpRpc);
        }
        self.active_transport = TransportKind::OfflineQueue;
        Err(SwalError::TransportError(
            "unable to broadcast block: all remote tiers unavailable".into(),
        ))
    }
}

fn write_offline_queue_sync(path: &Path, data: &[u8]) -> Result<(), SwalError> {
    #[cfg(test)]
    record_offline_io_thread();
    let mut file = File::create(path).map_err(|e| SwalError::StorageIo(e.to_string()))?;
    file.write_all(data)
        .map_err(|e| SwalError::StorageIo(e.to_string()))?;
    file.sync_all()
        .map_err(|e| SwalError::StorageIo(e.to_string()))?;
    Ok(())
}

#[cfg(test)]
static LAST_OFFLINE_IO_THREAD: std::sync::Mutex<Option<std::thread::ThreadId>> =
    std::sync::Mutex::new(None);

#[cfg(test)]
fn record_offline_io_thread() {
    if let Ok(mut guard) = LAST_OFFLINE_IO_THREAD.lock() {
        *guard = Some(std::thread::current().id());
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects
)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use ed25519_dalek::SigningKey;

    use super::*;
    use crate::crypto::{AppSource, TxPayload, sha256_domain};
    use crate::types::Nonce;

    const TEST_CHAIN_ID: ChainId = ChainId::new(202603);

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("swal_sync_test_{label}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test(flavor = "current_thread")]
    async fn offline_tx_queue_flush_async_runs_on_spawn_blocking_and_persists() {
        let dir = temp_dir("offline_flush_blocking");
        let queue_path = dir.join("offline_queue.json");
        let mut queue = OfflineTxQueue::open_persistent(&queue_path, TEST_CHAIN_ID).unwrap();
        let sender = SigningKey::from_bytes(&[33u8; 32]);
        let worker_tid = std::thread::current().id();

        let tx = UnverifiedTx::sign_ed25519(
            TEST_CHAIN_ID,
            &sender,
            Nonce::new(0),
            TxPayload::AttestEvent {
                app: AppSource::Shelf,
                batch_hash: sha256_domain(b"OFFLINE_TEST", &[b"batch-1"]),
                record_count: 3,
                event_timestamp: 1_700_000_100,
            },
        );

        *LAST_OFFLINE_IO_THREAD.lock().unwrap() = None;
        let added = queue.enqueue_async(TEST_CHAIN_ID, tx).await.unwrap();
        assert!(added);
        let io_tid = LAST_OFFLINE_IO_THREAD
            .lock()
            .unwrap()
            .expect("enqueue_async must record I/O thread");
        assert_ne!(
            io_tid, worker_tid,
            "OfflineTxQueue::flush_async must execute file write + fsync on tokio::task::spawn_blocking"
        );

        let reopened = OfflineTxQueue::open_persistent(&queue_path, TEST_CHAIN_ID).unwrap();
        assert_eq!(reopened.len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }
}

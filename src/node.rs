use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::crypto::UnverifiedTx;
use crate::governance::ProposerSchedule;
use crate::state::{SealedBlock, SwalChain};
use crate::storage::{StorageBackend, StorageMode, WalFileStorage};
use crate::sync::{ResilientTransport, TransportChannel, TransportKind};
use crate::types::{AccountId, BlockHeight, ChainId, Hash32, SwalError};

/// High-level operational health mode of a SWAL Network node.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeMode {
    Normal,
    DegradedTransport,
    DegradedStorage,
    Paused,
}

/// Structured node observability snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeHealthReport {
    pub mode: NodeMode,
    pub height: BlockHeight,
    pub last_verified_state_root: Hash32,
    pub pending_offline_queue: usize,
    pub active_transport: TransportKind,
}

const fn transport_kind_to_u8(kind: TransportKind) -> u8 {
    match kind {
        TransportKind::PrimaryEdgeMesh => 0,
        TransportKind::FallbackWsRelay => 1,
        TransportKind::FallbackHttpRpc => 2,
        TransportKind::OfflineQueue => 3,
    }
}

const fn u8_to_transport_kind(raw: u8) -> TransportKind {
    match raw {
        0 => TransportKind::PrimaryEdgeMesh,
        1 => TransportKind::FallbackWsRelay,
        2 => TransportKind::FallbackHttpRpc,
        _ => TransportKind::OfflineQueue,
    }
}

/// Lock-free observability cache so `GET /healthz` never blocks on in-flight
/// `broadcast_block` or `OfflineTxQueue::flush_async` operations.
#[derive(Debug)]
struct TransportStatusCache {
    pending_offline_queue: AtomicUsize,
    active_transport: AtomicU8,
    is_degraded: AtomicBool,
}

impl TransportStatusCache {
    fn from_transport<P, R, H>(transport: &ResilientTransport<P, R, H>) -> Self
    where
        P: TransportChannel,
        R: TransportChannel,
        H: TransportChannel,
    {
        Self {
            pending_offline_queue: AtomicUsize::new(transport.offline_queue().len()),
            active_transport: AtomicU8::new(transport_kind_to_u8(transport.active_transport())),
            is_degraded: AtomicBool::new(transport.is_degraded()),
        }
    }

    fn store(&self, pending_offline_queue: usize, active: TransportKind, is_degraded: bool) {
        self.pending_offline_queue
            .store(pending_offline_queue, Ordering::Release);
        self.active_transport
            .store(transport_kind_to_u8(active), Ordering::Release);
        self.is_degraded.store(is_degraded, Ordering::Release);
    }

    fn sync_from<P, R, H>(&self, transport: &ResilientTransport<P, R, H>)
    where
        P: TransportChannel,
        R: TransportChannel,
        H: TransportChannel,
    {
        self.store(
            transport.offline_queue().len(),
            transport.active_transport(),
            transport.is_degraded(),
        );
    }

    fn load(&self) -> (usize, TransportKind, bool) {
        (
            self.pending_offline_queue.load(Ordering::Acquire),
            u8_to_transport_kind(self.active_transport.load(Ordering::Acquire)),
            self.is_degraded.load(Ordering::Acquire),
        )
    }
}

/// Outcome of an RPC offline enqueue attempt with admission cap enforcement.
#[derive(Debug)]
pub(crate) enum OfflineEnqueueError {
    QueueFull,
    Swal(SwalError),
}

/// Cloneable handle coordinating `ResilientTransport` access outside `ctx.node.write().await`.
#[derive(Debug)]
pub(crate) struct TransportCoordinator<P, R, H> {
    transport: Arc<Mutex<ResilientTransport<P, R, H>>>,
    status: Arc<TransportStatusCache>,
}

impl<P, R, H> Clone for TransportCoordinator<P, R, H> {
    fn clone(&self) -> Self {
        Self {
            transport: Arc::clone(&self.transport),
            status: Arc::clone(&self.status),
        }
    }
}

impl<P, R, H> TransportCoordinator<P, R, H>
where
    P: TransportChannel,
    R: TransportChannel,
    H: TransportChannel,
{
    pub(crate) async fn is_degraded(&self) -> bool {
        let transport = self.transport.lock().await;
        self.status.sync_from(&transport);
        transport.is_degraded()
    }

    pub(crate) async fn broadcast_block(&self, block: &SealedBlock) -> TransportKind {
        let mut transport = self.transport.lock().await;
        // Transport degradation must never revert committed local consensus.
        let _ = transport.broadcast_block(block).await;
        self.status.sync_from(&transport);
        transport.active_transport()
    }

    pub(crate) async fn enqueue_offline_with_cap(
        &self,
        chain_id: ChainId,
        tx: UnverifiedTx,
        max_offline_queue: usize,
    ) -> Result<bool, OfflineEnqueueError> {
        let mut transport = self.transport.lock().await;
        // Sync the configured cap into the queue itself: the common insertion point
        // enforces it, while the length check shapes the HTTP 429 + Retry-After response.
        transport.offline_queue_mut().set_max_len(max_offline_queue);
        if transport.offline_queue().len() >= max_offline_queue {
            self.status.sync_from(&transport);
            return Err(OfflineEnqueueError::QueueFull);
        }
        let res = transport.enqueue_offline_async(chain_id, tx).await;
        self.status.sync_from(&transport);
        res.map_err(OfflineEnqueueError::Swal)
    }
}

/// Full SWAL Network node orchestrating deterministic state, WAL storage,
/// multi-tier P2P transport, liveness proposer scheduling, and observability.
#[derive(Debug)]
pub struct SwalNode<P, R, H> {
    pub chain: SwalChain,
    pub storage: WalFileStorage,
    pub transport: Arc<Mutex<ResilientTransport<P, R, H>>>,
    transport_status: Arc<TransportStatusCache>,
    pub proposer_schedule: ProposerSchedule,
}

impl<P, R, H> SwalNode<P, R, H>
where
    P: TransportChannel,
    R: TransportChannel,
    H: TransportChannel,
{
    /// Initializes a node and persists genesis block + snapshot 0 if WAL is empty.
    pub async fn init(
        chain: SwalChain,
        mut storage: WalFileStorage,
        transport: ResilientTransport<P, R, H>,
        slot_timeout_ms: u64,
    ) -> Result<Self, SwalError> {
        let existing = storage.load_wal_blocks().await?;
        if existing.is_empty()
            && let Some(genesis) = chain.blocks.first()
        {
            storage.append_block(genesis).await?;
            storage
                .save_snapshot_state(BlockHeight::ZERO, chain.state.clone())
                .await?;
        }
        let transport_status = Arc::new(TransportStatusCache::from_transport(&transport));
        Ok(Self {
            chain,
            storage,
            transport: Arc::new(Mutex::new(transport)),
            transport_status,
            proposer_schedule: ProposerSchedule::new(slot_timeout_ms),
        })
    }

    pub(crate) fn transport_coordinator(&self) -> TransportCoordinator<P, R, H> {
        TransportCoordinator {
            transport: Arc::clone(&self.transport),
            status: Arc::clone(&self.transport_status),
        }
    }

    /// Selects the proposer for the next block height, automatically rotating to
    /// `standby_proposer` if `elapsed_ms >= slot_timeout_ms`.
    pub fn select_next_proposer(&self, elapsed_ms: u64) -> Result<(AccountId, bool), SwalError> {
        let next_height = self.chain.height().next()?;
        self.proposer_schedule.select_proposer(
            &self.chain.state.authorities,
            next_height,
            elapsed_ms,
        )
    }

    /// Submits a transaction via the resilient transport chain (with offline store-and-forward).
    pub async fn submit_tx(&mut self, tx: UnverifiedTx) -> Result<TransportKind, SwalError> {
        let mut transport = self.transport.lock().await;
        let res = transport.broadcast_tx(self.chain.state.chain_id, tx).await;
        self.transport_status.sync_from(&transport);
        res
    }

    /// Drains any pending offline transactions once remote connectivity is restored.
    pub async fn drain_offline_queue(&mut self) -> Result<usize, SwalError> {
        let mut transport = self.transport.lock().await;
        let res = transport
            .drain_offline_queue(self.chain.state.chain_id)
            .await;
        self.transport_status.sync_from(&transport);
        res
    }

    /// Produces, seals, persists (WAL + periodic snapshot), and broadcasts a new block.
    /// Rejects writes safely when storage is in `StorageMode::DegradedReadOnly`.
    pub async fn commit_block(
        &mut self,
        proposer_key: &SigningKey,
        timestamp: u64,
        txs: Vec<UnverifiedTx>,
    ) -> Result<Hash32, SwalError> {
        if self.storage.mode() == StorageMode::DegradedReadOnly {
            return Err(SwalError::StorageReadOnly);
        }

        let draft = self.chain.draft_block(timestamp, txs)?;
        let (sealed, new_state) = draft.seal(proposer_key)?;
        self.storage.append_block(&sealed).await?;
        self.chain.commit_sealed(sealed.clone(), new_state);

        let interval = self.storage.snapshot_interval();
        if interval > 0
            && sealed
                .header
                .height
                .get()
                .checked_rem(interval)
                .is_some_and(|r| r == 0)
        {
            self.storage
                .save_snapshot_state(sealed.header.height, self.chain.state.clone())
                .await?;
        }

        // Transport degradation must never revert committed local consensus.
        let _ = self.transport_coordinator().broadcast_block(&sealed).await;
        Ok(sealed.hash)
    }

    /// Persists the latest state snapshot (if writable) and flushes the offline queue
    /// during graceful daemon shutdown.
    pub fn flush_on_shutdown(&mut self) -> Result<(), SwalError> {
        if self.storage.mode() == StorageMode::Healthy {
            self.storage
                .save_snapshot_state_sync(self.chain.height(), &self.chain.state)?;
        }
        let transport = self
            .transport
            .try_lock()
            .map_err(|_| SwalError::StorageIo("transport busy during shutdown flush".into()))?;
        transport.offline_queue.flush()?;
        Ok(())
    }

    /// Emits a structured observability report reflecting current node health.
    #[must_use]
    pub fn health_report(&self) -> NodeHealthReport {
        let height = self.chain.height();
        let (pending_offline, active_transport, transport_degraded) =
            if let Ok(transport) = self.transport.try_lock() {
                self.transport_status.sync_from(&transport);
                (
                    transport.offline_queue().len(),
                    transport.active_transport(),
                    transport.is_degraded(),
                )
            } else {
                self.transport_status.load()
            };

        let mode = if self.storage.mode() == StorageMode::DegradedReadOnly {
            NodeMode::DegradedStorage
        } else if self.chain.state.pause_flags.any_active(height) {
            NodeMode::Paused
        } else if transport_degraded {
            NodeMode::DegradedTransport
        } else {
            NodeMode::Normal
        };

        NodeHealthReport {
            mode,
            height,
            last_verified_state_root: self.chain.state.compute_state_root(),
            pending_offline_queue: pending_offline,
            active_transport,
        }
    }
}

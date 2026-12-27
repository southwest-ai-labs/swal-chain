use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::state::{SealedBlock, SwalChain, SwalState};
use crate::types::{BlockHeight, Hash32, SwalError};

/// Operational health mode of the persistence layer.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StorageMode {
    Healthy,
    /// Fallback 2: disk write failure or explicit read-only protection.
    /// Queries and proof verification remain available; writes are rejected safely.
    DegradedReadOnly,
}

/// Verified state snapshot persisted with a SHA-256 integrity checksum.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateSnapshot {
    pub height: BlockHeight,
    pub state: SwalState,
    pub checksum: Hash32,
}

impl StateSnapshot {
    pub fn new(height: BlockHeight, state: SwalState) -> Result<Self, SwalError> {
        let checksum = Self::compute_checksum(height, &state)?;
        Ok(Self {
            height,
            state,
            checksum,
        })
    }

    pub fn compute_checksum_from_encoded(height: BlockHeight, encoded_state: &[u8]) -> Hash32 {
        let mut h = Sha256::new();
        h.update(b"SWAL_SNAPSHOT_V2");
        h.update(height.get().to_le_bytes());
        h.update(encoded_state);
        Hash32(h.finalize().into())
    }

    pub fn compute_checksum(height: BlockHeight, state: &SwalState) -> Result<Hash32, SwalError> {
        let encoded = serde_json::to_vec(state).map_err(|e| SwalError::StorageIo(e.to_string()))?;
        Ok(Self::compute_checksum_from_encoded(height, &encoded))
    }

    /// Serializes `SwalState` once, computes its SHA-256 checksum from those bytes,
    /// and returns a snapshot JSON document compatible with `StateSnapshot::verify_checksum`.
    pub fn encode_single_pass(
        height: BlockHeight,
        state: &SwalState,
    ) -> Result<(Vec<u8>, Hash32), SwalError> {
        let encoded_state =
            serde_json::to_vec(state).map_err(|e| SwalError::StorageIo(e.to_string()))?;
        let checksum = Self::compute_checksum_from_encoded(height, &encoded_state);
        let height_json =
            serde_json::to_vec(&height).map_err(|e| SwalError::StorageIo(e.to_string()))?;
        let checksum_json =
            serde_json::to_vec(&checksum).map_err(|e| SwalError::StorageIo(e.to_string()))?;

        let mut out = Vec::with_capacity(
            encoded_state
                .len()
                .saturating_add(height_json.len())
                .saturating_add(checksum_json.len())
                .saturating_add(36),
        );
        out.extend_from_slice(br#"{"height":"#);
        out.extend_from_slice(&height_json);
        out.extend_from_slice(br#","state":"#);
        out.extend_from_slice(&encoded_state);
        out.extend_from_slice(br#","checksum":"#);
        out.extend_from_slice(&checksum_json);
        out.push(b'}');
        Ok((out, checksum))
    }

    pub fn verify_checksum(&self) -> Result<(), SwalError> {
        let expected = Self::compute_checksum(self.height, &self.state)?;
        if expected != self.checksum {
            return Err(SwalError::ChainCorruption {
                height: self.height.get(),
                reason: "snapshot SHA-256 checksum mismatch".into(),
            });
        }
        Ok(())
    }
}

/// Append-only WAL record wrapping a `SealedBlock` with its line checksum.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalEntry {
    pub block: SealedBlock,
    pub checksum: Hash32,
}

impl WalEntry {
    pub fn new(block: SealedBlock) -> Result<Self, SwalError> {
        let checksum = Self::compute_checksum(&block)?;
        Ok(Self { block, checksum })
    }

    pub fn compute_checksum(block: &SealedBlock) -> Result<Hash32, SwalError> {
        let encoded = serde_json::to_vec(block).map_err(|e| SwalError::StorageIo(e.to_string()))?;
        let mut h = Sha256::new();
        h.update(b"SWAL_WAL_ENTRY_V2");
        h.update(&encoded);
        Ok(Hash32(h.finalize().into()))
    }

    pub fn verify_checksum(&self) -> Result<(), SwalError> {
        let expected = Self::compute_checksum(&self.block)?;
        if expected != self.checksum {
            return Err(SwalError::ChainCorruption {
                height: self.block.header.height.get(),
                reason: "WAL entry SHA-256 checksum mismatch".into(),
            });
        }
        Ok(())
    }
}

/// Summary returned after startup recovery / quarantine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryReport {
    pub recovered_height: BlockHeight,
    pub quarantined_blocks: Vec<BlockHeight>,
    pub used_snapshot_height: Option<BlockHeight>,
}

/// Native Rust 2024 `Send`-safe async storage interface (zero `async-trait` macro).
pub trait StorageBackend: Send + Sync {
    fn mode(&self) -> StorageMode;
    fn append_block(
        &mut self,
        block: &SealedBlock,
    ) -> impl Future<Output = Result<(), SwalError>> + Send;
    fn save_snapshot(
        &mut self,
        snapshot: &StateSnapshot,
    ) -> impl Future<Output = Result<(), SwalError>> + Send;
    fn load_latest_snapshot(
        &self,
    ) -> impl Future<Output = Result<Option<StateSnapshot>, SwalError>> + Send;
    fn load_wal_blocks(&self) -> impl Future<Output = Result<Vec<SealedBlock>, SwalError>> + Send;
}

/// Resilient append-only WAL + periodic SHA-256 snapshots + quarantine recovery.
///
/// Fallback chain:
/// - Primary: append-only WAL + periodic snapshot with `fsync` (`File::sync_all`).
/// - Fallback 1: on head/WAL corruption, quarantine bad blocks and roll back to last valid snapshot + replay.
/// - Fallback 2: on disk/write failure, switch to `StorageMode::DegradedReadOnly`.
#[derive(Debug, Clone)]
pub struct WalFileStorage {
    base_dir: PathBuf,
    snapshot_interval: u64,
    mode: StorageMode,
}

impl WalFileStorage {
    pub fn open(base_dir: impl AsRef<Path>, snapshot_interval: u64) -> Result<Self, SwalError> {
        let base_dir = base_dir.as_ref().to_path_buf();
        fs::create_dir_all(&base_dir).map_err(|e| SwalError::StorageIo(e.to_string()))?;
        fs::create_dir_all(base_dir.join("snapshots"))
            .map_err(|e| SwalError::StorageIo(e.to_string()))?;
        fs::create_dir_all(base_dir.join("quarantine"))
            .map_err(|e| SwalError::StorageIo(e.to_string()))?;

        Ok(Self {
            base_dir,
            snapshot_interval: snapshot_interval.max(1),
            mode: StorageMode::Healthy,
        })
    }

    #[must_use]
    pub fn wal_path(&self) -> PathBuf {
        self.base_dir.join("wal.jsonl")
    }

    #[must_use]
    pub fn snapshot_path(&self, height: BlockHeight) -> PathBuf {
        self.base_dir
            .join("snapshots")
            .join(format!("snap_{}.json", height.get()))
    }

    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.base_dir.join("quarantine")
    }

    #[must_use]
    pub const fn snapshot_interval(&self) -> u64 {
        self.snapshot_interval
    }

    /// Explicitly transitions storage into `DegradedReadOnly` (Fallback 2).
    pub fn enter_read_only(&mut self) {
        self.mode = StorageMode::DegradedReadOnly;
    }

    fn ensure_writable(&self) -> Result<(), SwalError> {
        if self.mode == StorageMode::DegradedReadOnly {
            return Err(SwalError::StorageReadOnly);
        }
        Ok(())
    }

    /// Persists a `SealedBlock` to the append-only WAL with SHA-256 checksum and `fsync`.
    /// Transitions automatically to `DegradedReadOnly` on I/O write error.
    pub fn append_block_sync(&mut self, block: &SealedBlock) -> Result<(), SwalError> {
        self.ensure_writable()?;
        let entry = WalEntry::new(block.clone())?;
        let line =
            serde_json::to_string(&entry).map_err(|e| SwalError::StorageIo(e.to_string()))?;

        if let Err(err) = write_wal_line_sync(&self.wal_path(), &line) {
            self.mode = StorageMode::DegradedReadOnly;
            return Err(SwalError::StorageIo(err.to_string()));
        }
        Ok(())
    }

    /// Persists a checksummed state snapshot with atomic rename + `fsync`.
    pub fn save_snapshot_sync(&mut self, snapshot: &StateSnapshot) -> Result<(), SwalError> {
        self.ensure_writable()?;
        let data = serde_json::to_vec(snapshot).map_err(|e| SwalError::StorageIo(e.to_string()))?;
        let target = self.snapshot_path(snapshot.height);
        let tmp = self.snapshot_tmp_path(snapshot.height);

        if let Err(err) = write_snapshot_bytes_sync(&tmp, &target, &data) {
            self.mode = StorageMode::DegradedReadOnly;
            return Err(SwalError::StorageIo(err.to_string()));
        }
        Ok(())
    }

    /// Persists a state snapshot using single-pass JSON serialization, atomic rename, and `fsync`.
    pub fn save_snapshot_state_sync(
        &mut self,
        height: BlockHeight,
        state: &SwalState,
    ) -> Result<(), SwalError> {
        self.ensure_writable()?;
        let (data, _) = StateSnapshot::encode_single_pass(height, state)?;
        let target = self.snapshot_path(height);
        let tmp = self.snapshot_tmp_path(height);

        if let Err(err) = write_snapshot_bytes_sync(&tmp, &target, &data) {
            self.mode = StorageMode::DegradedReadOnly;
            return Err(SwalError::StorageIo(err.to_string()));
        }
        Ok(())
    }

    /// Async single-pass snapshot persistence offloaded to `tokio::task::spawn_blocking`.
    pub async fn save_snapshot_state(
        &mut self,
        height: BlockHeight,
        state: SwalState,
    ) -> Result<(), SwalError> {
        self.ensure_writable()?;
        let target = self.snapshot_path(height);
        let tmp = self.snapshot_tmp_path(height);

        let res = run_blocking(move || {
            let (data, _) = StateSnapshot::encode_single_pass(height, &state)?;
            write_snapshot_bytes_sync(&tmp, &target, &data)
                .map_err(|e| SwalError::StorageIo(e.to_string()))
        })
        .await;

        if let Err(err) = res {
            self.mode = StorageMode::DegradedReadOnly;
            return Err(err);
        }
        Ok(())
    }

    fn snapshot_tmp_path(&self, height: BlockHeight) -> PathBuf {
        self.base_dir
            .join("snapshots")
            .join(format!("snap_{}.tmp", height.get()))
    }

    /// Loads the highest-height snapshot whose SHA-256 checksum is valid.
    pub fn load_latest_valid_snapshot(&self) -> Result<Option<StateSnapshot>, SwalError> {
        let dir = self.base_dir.join("snapshots");
        let entries = fs::read_dir(&dir).map_err(|e| SwalError::StorageIo(e.to_string()))?;
        let mut best: Option<StateSnapshot> = None;

        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            let Ok(snap) = serde_json::from_slice::<StateSnapshot>(&bytes) else {
                continue;
            };
            if snap.verify_checksum().is_err() {
                continue;
            }
            let replace = best.as_ref().is_none_or(|cur| snap.height > cur.height);
            if replace {
                best = Some(snap);
            }
        }
        Ok(best)
    }

    /// Reads all raw WAL lines, returning valid parsed entries or quarantined raw lines.
    fn read_wal_entries(&self) -> Result<(Vec<WalEntry>, Vec<String>), SwalError> {
        let path = self.wal_path();
        if !path.exists() {
            return Ok((Vec::new(), Vec::new()));
        }
        let file = File::open(&path).map_err(|e| SwalError::StorageIo(e.to_string()))?;
        let reader = BufReader::new(file);
        let mut entries = Vec::new();
        let mut corrupted_lines = Vec::new();

        for line_res in reader.lines() {
            let line = line_res.map_err(|e| SwalError::StorageIo(e.to_string()))?;
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<WalEntry>(&line) {
                Ok(entry) if entry.verify_checksum().is_ok() => entries.push(entry),
                _ => corrupted_lines.push(line),
            }
        }
        Ok((entries, corrupted_lines))
    }

    fn quarantine_payload(&self, label: &str, content: &[u8]) -> Result<(), SwalError> {
        let path = self.quarantine_dir().join(format!("{label}.corrupt"));
        let mut file = File::create(&path).map_err(|e| SwalError::StorageIo(e.to_string()))?;
        file.write_all(content)
            .map_err(|e| SwalError::StorageIo(e.to_string()))?;
        file.sync_all()
            .map_err(|e| SwalError::StorageIo(e.to_string()))?;
        Ok(())
    }

    fn rewrite_clean_wal(&mut self, valid_blocks: &[SealedBlock]) -> Result<(), SwalError> {
        self.ensure_writable()?;
        let tmp = self.base_dir.join("wal.jsonl.clean");
        let mut file = File::create(&tmp).map_err(|e| SwalError::StorageIo(e.to_string()))?;
        for blk in valid_blocks {
            let entry = WalEntry::new(blk.clone())?;
            let line =
                serde_json::to_string(&entry).map_err(|e| SwalError::StorageIo(e.to_string()))?;
            writeln!(file, "{line}").map_err(|e| SwalError::StorageIo(e.to_string()))?;
        }
        file.sync_all()
            .map_err(|e| SwalError::StorageIo(e.to_string()))?;
        fs::rename(&tmp, self.wal_path()).map_err(|e| SwalError::StorageIo(e.to_string()))?;
        Ok(())
    }

    /// Startup helper: recovers an existing WAL (quarantining any corrupted head block)
    /// or initializes a fresh WAL + snapshot 0 from `genesis_chain`.
    pub fn recover_or_init(
        &mut self,
        genesis_chain: SwalChain,
    ) -> Result<(SwalChain, Option<RecoveryReport>), SwalError> {
        let wal_exists = self.wal_path().exists()
            && fs::metadata(self.wal_path())
                .map(|m| m.len() > 0)
                .unwrap_or(false);
        if wal_exists {
            let (chain, report) = self.recover_chain(genesis_chain.genesis_state().clone())?;
            return Ok((chain, Some(report)));
        }

        if let Some(genesis_blk) = genesis_chain.blocks.first() {
            self.append_block_sync(genesis_blk)?;
            self.save_snapshot_state_sync(BlockHeight::ZERO, &genesis_chain.state)?;
        }
        Ok((genesis_chain, None))
    }

    /// Startup self-healing recovery (Fallback 1):
    ///
    /// 1. Validates WAL checksums and replays blocks deterministically from genesis.
    /// 2. If any block fails checksum, signature, Merkle root, or state_root verification,
    ///    quarantines the corrupted block(s), rolls back to the latest valid snapshot/height,
    ///    rewrites a clean WAL, and returns a verified `SwalChain` + `RecoveryReport`.
    pub fn recover_chain(
        &mut self,
        genesis_state: SwalState,
    ) -> Result<(SwalChain, RecoveryReport), SwalError> {
        let (entries, bad_lines) = self.read_wal_entries()?;
        let mut quarantined_heights: Vec<BlockHeight> = Vec::new();

        for (idx, line) in bad_lines.iter().enumerate() {
            self.quarantine_payload(&format!("wal_line_{idx}"), line.as_bytes())?;
        }

        let latest_snap = self.load_latest_valid_snapshot()?;
        let mut valid_blocks: Vec<SealedBlock> = Vec::new();
        let mut replay_state = genesis_state.clone();
        let chain_id = genesis_state.chain_id;

        for (idx, entry) in entries.into_iter().enumerate() {
            let blk = entry.block;
            let height = blk.header.height;
            let check: Result<SwalState, SwalError> = (|| {
                if idx == 0 {
                    if height != BlockHeight::ZERO || blk.header.prev_hash != Hash32::ZERO {
                        return Err(SwalError::ChainCorruption {
                            height: height.get(),
                            reason: "invalid genesis in WAL".into(),
                        });
                    }
                    blk.verify_seal(chain_id, &genesis_state.authorities)?;
                    if blk.header.state_root != genesis_state.compute_state_root() {
                        return Err(SwalError::ChainCorruption {
                            height: 0,
                            reason: "genesis state_root mismatch".into(),
                        });
                    }
                    return Ok(genesis_state.clone());
                }

                let Some(prev) = valid_blocks.last() else {
                    return Err(SwalError::ChainCorruption {
                        height: height.get(),
                        reason: "missing predecessor block".into(),
                    });
                };
                if height != prev.header.height.next()? || blk.header.prev_hash != prev.hash {
                    return Err(SwalError::ChainCorruption {
                        height: height.get(),
                        reason: "broken chain link".into(),
                    });
                }

                let mut candidate = replay_state.clone();
                for raw_tx in &blk.transactions {
                    let verified = candidate.verify_tx(raw_tx.clone())?;
                    candidate.apply_tx(&verified, height)?;
                }
                blk.verify_seal(chain_id, &candidate.authorities)?;
                if blk.header.state_root != candidate.compute_state_root() {
                    return Err(SwalError::ChainCorruption {
                        height: height.get(),
                        reason: "state_root mismatch".into(),
                    });
                }
                Ok(candidate)
            })();

            match check {
                Ok(next_state) => {
                    replay_state = next_state;
                    valid_blocks.push(blk);
                }
                Err(_) => {
                    let payload = serde_json::to_vec(&blk).unwrap_or_default();
                    self.quarantine_payload(&format!("block_{}", height.get()), &payload)?;
                    quarantined_heights.push(height);
                    break;
                }
            }
        }

        let used_snapshot_height = latest_snap.as_ref().map(|s| s.height);
        if (!quarantined_heights.is_empty() || !bad_lines.is_empty())
            && self.mode == StorageMode::Healthy
        {
            self.rewrite_clean_wal(&valid_blocks)?;
        }

        if let Some(snap) = latest_snap
            && valid_blocks
                .last()
                .is_some_and(|b| b.header.height == snap.height)
            && snap.state.compute_state_root() == replay_state.compute_state_root()
        {
            replay_state = snap.state;
        }

        let chain = SwalChain::from_recovered(genesis_state, replay_state, valid_blocks)?;
        let report = RecoveryReport {
            recovered_height: chain.height(),
            quarantined_blocks: quarantined_heights,
            used_snapshot_height,
        };
        Ok((chain, report))
    }
}

impl StorageBackend for WalFileStorage {
    fn mode(&self) -> StorageMode {
        self.mode
    }

    async fn append_block(&mut self, block: &SealedBlock) -> Result<(), SwalError> {
        self.ensure_writable()?;
        let wal_path = self.wal_path();
        let block = block.clone();
        let res = run_blocking(move || {
            let entry = WalEntry::new(block)?;
            let line =
                serde_json::to_string(&entry).map_err(|e| SwalError::StorageIo(e.to_string()))?;
            write_wal_line_sync(&wal_path, &line).map_err(|e| SwalError::StorageIo(e.to_string()))
        })
        .await;

        if let Err(err) = res {
            self.mode = StorageMode::DegradedReadOnly;
            return Err(err);
        }
        Ok(())
    }

    async fn save_snapshot(&mut self, snapshot: &StateSnapshot) -> Result<(), SwalError> {
        self.ensure_writable()?;
        let target = self.snapshot_path(snapshot.height);
        let tmp = self.snapshot_tmp_path(snapshot.height);
        let snapshot = snapshot.clone();
        let res = run_blocking(move || {
            let data =
                serde_json::to_vec(&snapshot).map_err(|e| SwalError::StorageIo(e.to_string()))?;
            write_snapshot_bytes_sync(&tmp, &target, &data)
                .map_err(|e| SwalError::StorageIo(e.to_string()))
        })
        .await;

        if let Err(err) = res {
            self.mode = StorageMode::DegradedReadOnly;
            return Err(err);
        }
        Ok(())
    }

    async fn load_latest_snapshot(&self) -> Result<Option<StateSnapshot>, SwalError> {
        let storage = self.clone();
        run_blocking(move || storage.load_latest_valid_snapshot()).await
    }

    async fn load_wal_blocks(&self) -> Result<Vec<SealedBlock>, SwalError> {
        let storage = self.clone();
        run_blocking(move || {
            let (entries, _) = storage.read_wal_entries()?;
            Ok(entries.into_iter().map(|e| e.block).collect())
        })
        .await
    }
}

fn write_wal_line_sync(wal_path: &Path, line: &str) -> std::io::Result<()> {
    #[cfg(test)]
    record_blocking_io_thread();
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(wal_path)?;
    writeln!(file, "{line}")?;
    file.sync_all()?;
    Ok(())
}

fn write_snapshot_bytes_sync(tmp: &Path, target: &Path, data: &[u8]) -> std::io::Result<()> {
    #[cfg(test)]
    record_blocking_io_thread();
    let mut file = File::create(tmp)?;
    file.write_all(data)?;
    file.sync_all()?;
    fs::rename(tmp, target)?;
    Ok(())
}

async fn run_blocking<F, T>(f: F) -> Result<T, SwalError>
where
    F: FnOnce() -> Result<T, SwalError> + Send + 'static,
    T: Send + 'static,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle
            .spawn_blocking(f)
            .await
            .map_err(|e| SwalError::StorageIo(format!("blocking storage task failed: {e}")))?
    } else {
        f()
    }
}

#[cfg(test)]
static LAST_STORAGE_IO_THREAD: std::sync::Mutex<Option<std::thread::ThreadId>> =
    std::sync::Mutex::new(None);

#[cfg(test)]
fn record_blocking_io_thread() {
    if let Ok(mut guard) = LAST_STORAGE_IO_THREAD.lock() {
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
    use crate::amm::AmmPool;
    use crate::crypto::{AppSource, TxPayload, UnverifiedTx, sha256_domain};
    use crate::governance::AuthoritySet;
    use crate::state::GenesisAccount;
    use crate::types::{AccountId, BasisPoints, ChainId, MicroSwal, MicroUsdc, Nonce, SWAL_UNIT};

    const TEST_CHAIN_ID: ChainId = ChainId::new(202603);

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("swal_storage_test_{label}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_genesis() -> (SwalChain, SigningKey, SigningKey) {
        let auth1 = SigningKey::from_bytes(&[1u8; 32]);
        let auth2 = SigningKey::from_bytes(&[2u8; 32]);
        let sender = SigningKey::from_bytes(&[20u8; 32]);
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
                account_id: AccountId(sender.verifying_key().to_bytes()),
                swal_balance: MicroSwal::new(100_000 * SWAL_UNIT),
                usdc_balance: MicroUsdc::new(50_000 * SWAL_UNIT),
                karma: BasisPoints::ZERO_FEE_THRESHOLD,
                is_verified_operator: true,
                vesting: None,
            }],
            amm,
        )
        .unwrap();
        (chain, auth1, sender)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn wal_and_single_pass_snapshot_run_on_spawn_blocking_and_recover() {
        let dir = temp_dir("spawn_blocking_single_pass");
        let (genesis_chain, auth1, sender) = make_genesis();
        let mut working_chain = genesis_chain.clone();
        let mut storage = WalFileStorage::open(&dir, 1).unwrap();
        let worker_tid = std::thread::current().id();

        // Persist genesis block via async append_block and verify it ran on a blocking pool thread.
        *LAST_STORAGE_IO_THREAD.lock().unwrap() = None;
        storage
            .append_block(&working_chain.blocks[0])
            .await
            .unwrap();
        let wal_tid = LAST_STORAGE_IO_THREAD
            .lock()
            .unwrap()
            .expect("append_block must record I/O thread");
        assert_ne!(
            wal_tid, worker_tid,
            "WalFileStorage::append_block must execute disk write + fsync on tokio::task::spawn_blocking"
        );

        // Produce a block with a transaction and persist WAL + single-pass snapshot.
        let tx = UnverifiedTx::sign_ed25519(
            TEST_CHAIN_ID,
            &sender,
            Nonce::new(0),
            TxPayload::AttestEvent {
                app: AppSource::Fize,
                batch_hash: sha256_domain(b"SNAP_TEST", &[b"block-1"]),
                record_count: 7,
                event_timestamp: 1_700_000_010,
            },
        );
        let sealed = working_chain
            .produce_block(&auth1, 1_700_000_010, vec![tx])
            .unwrap()
            .clone();
        storage.append_block(&sealed).await.unwrap();

        *LAST_STORAGE_IO_THREAD.lock().unwrap() = None;
        storage
            .save_snapshot_state(sealed.header.height, working_chain.state.clone())
            .await
            .unwrap();
        let snap_tid = LAST_STORAGE_IO_THREAD
            .lock()
            .unwrap()
            .expect("save_snapshot_state must record I/O thread");
        assert_ne!(
            snap_tid, worker_tid,
            "WalFileStorage::save_snapshot_state must execute on tokio::task::spawn_blocking"
        );

        // Single-pass snapshot JSON must be byte-for-byte compatible with StateSnapshot::new
        // and pass StateSnapshot::verify_checksum().
        let on_disk = fs::read(storage.snapshot_path(sealed.header.height)).unwrap();
        let expected_snap =
            StateSnapshot::new(sealed.header.height, working_chain.state.clone()).unwrap();
        let expected_bytes = serde_json::to_vec(&expected_snap).unwrap();
        assert_eq!(on_disk, expected_bytes);

        let parsed: StateSnapshot = serde_json::from_slice(&on_disk).unwrap();
        assert!(parsed.verify_checksum().is_ok());

        // Fresh storage instance must recover the chain cleanly using the single-pass snapshot.
        let mut recovery_storage = WalFileStorage::open(&dir, 1).unwrap();
        let (recovered, report) = recovery_storage.recover_or_init(genesis_chain).unwrap();
        let report = report.expect("existing WAL must trigger recovery");
        assert_eq!(report.recovered_height, BlockHeight::new(1));
        assert_eq!(report.used_snapshot_height, Some(BlockHeight::new(1)));
        assert!(report.quarantined_blocks.is_empty());
        assert_eq!(
            recovered.state.compute_state_root(),
            working_chain.state.compute_state_root()
        );
        assert!(recovered.verify_chain().is_ok());

        let _ = fs::remove_dir_all(&dir);
    }
}

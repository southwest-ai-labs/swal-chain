#![forbid(unsafe_code)]
#![cfg(feature = "node")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects
)]

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use tokio::sync::RwLock;
use tower::ServiceExt;

use swal_chain::{
    AccountId, AmmPool, AppSource, AuthoritySet, BasisPoints, BlockHeight, ChainId, GenesisAccount,
    HttpBatchChannel, MicroSwal, MicroUsdc, Nonce, OfflineTxQueue, ResilientTransport, RpcContext,
    SWAL_UNIT, SealedBlock, SwalChain, SwalError, SwalNode, TransportChannel, TransportKind,
    TxAdmissionConfig, TxPayload, TxSubmitResponse, UnverifiedTx, WalFileStorage, WsRelayChannel,
    build_router, sha256_domain,
};

const BENCH_CHAIN_ID: ChainId = ChainId::new(202603);

#[derive(Debug, Clone)]
struct DelayedPrimaryChannel {
    delay: Duration,
    sent_blocks: usize,
}

impl DelayedPrimaryChannel {
    fn new(delay: Duration) -> Self {
        Self {
            delay,
            sent_blocks: 0,
        }
    }
}

impl TransportChannel for DelayedPrimaryChannel {
    fn kind(&self) -> TransportKind {
        TransportKind::PrimaryEdgeMesh
    }

    fn is_available(&self) -> bool {
        true
    }

    async fn send_tx(&mut self, _chain_id: ChainId, _tx: &UnverifiedTx) -> Result<(), SwalError> {
        Ok(())
    }

    async fn broadcast_block(&mut self, _block: &SealedBlock) -> Result<(), SwalError> {
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        self.sent_blocks += 1;
        Ok(())
    }
}

fn temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("swal_bench_{label}_{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn percentile_us(sorted_us: &[u128], pct: usize) -> u128 {
    if sorted_us.is_empty() {
        return 0;
    }
    let idx = (sorted_us.len().saturating_sub(1) * pct) / 100;
    sorted_us[idx]
}

async fn run_read_under_write_bench(label: &str, broadcast_delay: Duration, tx_count: u64) {
    let dir = temp_dir(label);
    let auth1 = SigningKey::from_bytes(&[1u8; 32]);
    let auth2 = SigningKey::from_bytes(&[2u8; 32]);
    let sender = SigningKey::from_bytes(&[20u8; 32]);
    let sender_id = AccountId(sender.verifying_key().to_bytes());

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
        BENCH_CHAIN_ID,
        authorities,
        &auth1,
        1_700_000_000,
        vec![GenesisAccount {
            account_id: sender_id,
            swal_balance: MicroSwal::new(100_000 * SWAL_UNIT),
            usdc_balance: MicroUsdc::new(50_000 * SWAL_UNIT),
            karma: BasisPoints::ZERO_FEE_THRESHOLD,
            is_verified_operator: true,
            vesting: None,
        }],
        amm,
    )
    .unwrap();

    // Use DEFAULT_SNAPSHOT_INTERVAL = 10 to exercise periodic snapshots under load.
    let storage = WalFileStorage::open(&dir, 10).unwrap();
    let offline =
        OfflineTxQueue::open_persistent(dir.join("offline_queue.json"), BENCH_CHAIN_ID).unwrap();
    let transport = ResilientTransport::new(
        DelayedPrimaryChannel::new(broadcast_delay),
        WsRelayChannel::new(vec![("wss://relay.local".into(), true)], 100, 1_000),
        HttpBatchChannel::new(true),
        offline,
    );
    let node = SwalNode::init(chain, storage, transport, 5_000)
        .await
        .unwrap();
    let shared = Arc::new(RwLock::new(node));
    let ctx = RpcContext::with_admission_config(
        Arc::clone(&shared),
        auth1,
        TxAdmissionConfig::new(1_000, 1_000, 60, 1024, 1024),
    );
    let app = build_router(ctx);

    let done = Arc::new(AtomicBool::new(false));
    let reader_done = Arc::clone(&done);
    let reader_app = app.clone();
    let account_uri = format!("/v1/accounts/{sender_id}");

    let reader_handle = tokio::spawn(async move {
        let uris = ["/healthz", "/v1/blocks/latest", account_uri.as_str()];
        let mut latencies_us = Vec::with_capacity(512);
        let mut i = 0usize;
        while !reader_done.load(Ordering::Relaxed) {
            let uri = uris[i % uris.len()];
            i += 1;
            let start = Instant::now();
            let resp = reader_app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri(uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "GET {uri} failed");
            latencies_us.push(start.elapsed().as_micros());
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        latencies_us
    });

    let write_start = Instant::now();
    for nonce in 0..tx_count {
        let tx = UnverifiedTx::sign_ed25519(
            BENCH_CHAIN_ID,
            &sender,
            Nonce::new(nonce),
            TxPayload::AttestEvent {
                app: AppSource::Fize,
                batch_hash: sha256_domain(b"BENCH_BATCH", &[&nonce.to_le_bytes()]),
                record_count: 5,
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
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let parsed: TxSubmitResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed.height, Some(BlockHeight::new(nonce + 1)));
    }
    let write_elapsed = write_start.elapsed();

    done.store(true, Ordering::Relaxed);
    let mut latencies_us = reader_handle.await.unwrap();
    latencies_us.sort_unstable();

    let p50 = percentile_us(&latencies_us, 50);
    let p95 = percentile_us(&latencies_us, 95);
    let p99 = percentile_us(&latencies_us, 99);
    let max = latencies_us.last().copied().unwrap_or(0);

    println!(
        "[BENCH {label}] txs={tx_count} write_total_ms={} reads={} read_p50_us={p50} read_p95_us={p95} read_p99_us={p99} read_max_us={max}",
        write_elapsed.as_millis(),
        latencies_us.len()
    );

    let node = shared.read().await;
    assert_eq!(node.chain.height(), BlockHeight::new(tx_count));
    assert!(node.chain.verify_chain().is_ok());

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bench_concurrent_reads_under_sustained_writes() {
    run_read_under_write_bench("disk_only_0ms_broadcast", Duration::ZERO, 25).await;
    run_read_under_write_bench("disk_plus_10ms_broadcast", Duration::from_millis(10), 25).await;
}

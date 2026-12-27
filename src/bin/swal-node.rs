#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::float_arithmetic,
    clippy::arithmetic_side_effects
)]

use std::env;
use std::path::PathBuf;
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use tokio::net::TcpListener;
use tokio::sync::RwLock;

use swal_chain::{
    AccountId, AmmPool, AuthoritySet, BasisPoints, BlockHeight, ChainId, EdgeMeshChannel,
    GenesisAccount, HttpBatchChannel, MicroSwal, MicroUsdc, OfflineTxQueue, ResilientTransport,
    RpcContext, SWAL_UNIT, SwalChain, SwalError, SwalNode, TxAdmissionConfig, VestingSchedule,
    WalFileStorage, WsRelayChannel, build_router,
};

const DEVNET_CHAIN_ID: ChainId = ChainId::new(202603);
const DEFAULT_SLOT_TIMEOUT_MS: u64 = 5_000;
const DEFAULT_SNAPSHOT_INTERVAL: u64 = 10;

const DEVNET_AMM_SWAL: u128 = 10_000_000_000_000;
const DEVNET_AMM_USDC: u128 = 2_000_000_000_000;
const DEVNET_OPERATOR_SWAL: u128 = 1_000_000_000_000;
const DEVNET_OPERATOR_USDC: u128 = 250_000_000_000;
const DEVNET_TEAM_VESTING_SWAL: u128 = 50_000_000_000_000;
const DEVNET_INCENTIVE_POOL_SWAL: u128 = 100_000_000_000_000;
const DEVNET_MAX_INCENTIVE_PER_EPOCH: u128 = 500_000_000_000;

struct CliConfig {
    data_dir: PathBuf,
    listen: String,
    devnet: bool,
}

fn parse_cli() -> Result<CliConfig, String> {
    let mut data_dir = env::var("SWAL_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("./swal-data"));
    let mut listen = env::var("SWAL_LISTEN").unwrap_or_else(|_| "127.0.0.1:8545".into());
    let mut devnet = env::var("SWAL_DEVNET")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--data-dir" => {
                let Some(val) = args.next() else {
                    return Err("missing value for --data-dir".into());
                };
                data_dir = PathBuf::from(val);
            }
            "--listen" => {
                let Some(val) = args.next() else {
                    return Err("missing value for --listen".into());
                };
                listen = val;
            }
            "--devnet" => {
                devnet = true;
            }
            other => {
                return Err(format!("unknown argument: {other}"));
            }
        }
    }

    Ok(CliConfig {
        data_dir,
        listen,
        devnet,
    })
}

struct DevnetBundle {
    chain: SwalChain,
    proposer_key: SigningKey,
    fize_id: AccountId,
    shelf_id: AccountId,
    garag_id: AccountId,
    team_id: AccountId,
}

fn build_devnet_genesis() -> Result<DevnetBundle, SwalError> {
    let auth1 = SigningKey::from_bytes(&[1u8; 32]);
    let auth2 = SigningKey::from_bytes(&[2u8; 32]);
    let auth3 = SigningKey::from_bytes(&[3u8; 32]);

    let fize_id = AccountId(
        SigningKey::from_bytes(&[10u8; 32])
            .verifying_key()
            .to_bytes(),
    );
    let shelf_id = AccountId(
        SigningKey::from_bytes(&[11u8; 32])
            .verifying_key()
            .to_bytes(),
    );
    let garag_id = AccountId(
        SigningKey::from_bytes(&[12u8; 32])
            .verifying_key()
            .to_bytes(),
    );
    let team_id = AccountId(
        SigningKey::from_bytes(&[13u8; 32])
            .verifying_key()
            .to_bytes(),
    );

    let authorities = AuthoritySet::new(
        vec![
            AccountId(auth1.verifying_key().to_bytes()),
            AccountId(auth2.verifying_key().to_bytes()),
            AccountId(auth3.verifying_key().to_bytes()),
        ],
        2,
    )?;

    let amm = AmmPool::new(
        MicroSwal::new(DEVNET_AMM_SWAL),
        MicroUsdc::new(DEVNET_AMM_USDC),
    )?;

    let team_vesting = VestingSchedule::new(
        MicroSwal::new(DEVNET_TEAM_VESTING_SWAL),
        BlockHeight::new(1_000),
        BlockHeight::new(10_000),
    )?;

    let chain = SwalChain::new_genesis_with_incentive_pool(
        DEVNET_CHAIN_ID,
        authorities,
        &auth1,
        1_700_000_000,
        vec![
            GenesisAccount {
                account_id: fize_id,
                swal_balance: MicroSwal::new(DEVNET_OPERATOR_SWAL),
                usdc_balance: MicroUsdc::new(DEVNET_OPERATOR_USDC),
                karma: BasisPoints::ZERO_FEE_THRESHOLD,
                is_verified_operator: true,
                vesting: None,
            },
            GenesisAccount {
                account_id: shelf_id,
                swal_balance: MicroSwal::new(DEVNET_OPERATOR_SWAL),
                usdc_balance: MicroUsdc::new(DEVNET_OPERATOR_USDC),
                karma: BasisPoints::ZERO_FEE_THRESHOLD,
                is_verified_operator: true,
                vesting: None,
            },
            GenesisAccount {
                account_id: garag_id,
                swal_balance: MicroSwal::new(DEVNET_OPERATOR_SWAL),
                usdc_balance: MicroUsdc::new(DEVNET_OPERATOR_USDC),
                karma: BasisPoints::ZERO_FEE_THRESHOLD,
                is_verified_operator: true,
                vesting: None,
            },
            GenesisAccount {
                account_id: team_id,
                swal_balance: MicroSwal::new(DEVNET_TEAM_VESTING_SWAL),
                usdc_balance: MicroUsdc::ZERO,
                karma: BasisPoints::ZERO,
                is_verified_operator: false,
                vesting: Some(team_vesting),
            },
        ],
        amm,
        MicroSwal::new(DEVNET_INCENTIVE_POOL_SWAL),
        MicroSwal::new(DEVNET_MAX_INCENTIVE_PER_EPOCH),
    )?;

    let _ = SWAL_UNIT;
    Ok(DevnetBundle {
        chain,
        proposer_key: auth1,
        fize_id,
        shelf_id,
        garag_id,
        team_id,
    })
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            let _ = sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = parse_cli().map_err(std::io::Error::other)?;
    let devnet = build_devnet_genesis()?;

    let mut storage = WalFileStorage::open(&cfg.data_dir, DEFAULT_SNAPSHOT_INTERVAL)?;
    let (chain, recovery) = storage.recover_or_init(devnet.chain)?;

    if let Some(report) = recovery {
        eprintln!(
            "swal-node recovered WAL at height={} (quarantined_blocks={:?})",
            report.recovered_height.get(),
            report.quarantined_blocks
        );
    }

    let queue_path = cfg.data_dir.join("offline_queue.json");
    // The queue cap is enforced at the common insertion point; seed it with
    // the same env-derived admission config the router will use.
    let offline_queue = OfflineTxQueue::open_persistent(&queue_path, chain.state.chain_id)?
        .with_max_len(TxAdmissionConfig::from_env().max_offline_queue);
    let transport = ResilientTransport::new(
        EdgeMeshChannel::new(true),
        WsRelayChannel::new(
            vec![
                ("wss://relay-1.swal.network".into(), true),
                ("wss://relay-2.swal.network".into(), true),
            ],
            250,
            10_000,
        ),
        HttpBatchChannel::new(true),
        offline_queue,
    );

    let node = SwalNode::init(chain, storage, transport, DEFAULT_SLOT_TIMEOUT_MS).await?;
    let report = node.health_report();
    eprintln!(
        "swal-node v0.5.0 listening on http://{} | mode={:?} | height={} | state_root={}",
        cfg.listen,
        report.mode,
        report.height.get(),
        report.last_verified_state_root
    );
    if cfg.devnet {
        eprintln!(
            "devnet accounts:\n  Fi'ze : {}\n  Shelf : {}\n  Gara-G: {}\n  Team  : {}",
            devnet.fize_id, devnet.shelf_id, devnet.garag_id, devnet.team_id
        );
    }

    let shared_node = Arc::new(RwLock::new(node));
    let ctx = RpcContext::new(Arc::clone(&shared_node), devnet.proposer_key);
    let router = build_router(ctx);

    let listener = TcpListener::bind(&cfg.listen).await?;
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    let mut guard = shared_node.write().await;
    if let Err(err) = guard.flush_on_shutdown() {
        eprintln!("warning: flush on shutdown failed: {err}");
    }
    eprintln!("swal-node shutdown complete.");
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(run())
}

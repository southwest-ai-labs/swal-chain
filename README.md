# swal-chain

[![CI](https://github.com/southwest-ai-labs/swal-chain/actions/workflows/ci.yml/badge.svg)](https://github.com/southwest-ai-labs/swal-chain/actions/workflows/ci.yml)
[![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-blue.svg)](LICENSE)
[![Rust 1.95+](https://img.shields.io/badge/rust-1.95%2B-orange.svg)](Cargo.toml)

An experimental application ledger in Rust: a deterministic state machine, a write-ahead log with snapshots, hybrid Ed25519 + ML-DSA-65 signatures, and an HTTP API.

> [!WARNING]
> **Devnet software. Not audited. Do not use it to hold anything of value.**
>
> - `swal-node` runs a **single node**. There is no consensus between nodes, and the peer transports in [`src/sync.rs`](src/sync.rs) are in-process placeholders that send nothing over the network.
> - The node always starts from a devnet genesis and signs blocks with **fixed, publicly known test keys** in [`src/bin/swal-node.rs`](src/bin/swal-node.rs), with or without `--devnet`. Anyone can sign as those accounts, so keep it bound to `127.0.0.1`.
> - The state and WAL formats may change between versions without a migration path.
> - All balances are test units. Nothing in this repository is an offer or sale of a token.

## What it does

- **Deterministic ledger.** Checked integer arithmetic only, no floating point in balances, splits, vesting or pricing.
- **Durable storage.** Append-only WAL, checksummed snapshots, quarantine of corrupt entries, and a read-only mode when storage fails.
- **Hybrid signatures.** Ed25519 with optional NIST FIPS 204 ML-DSA-65, plus height-bounded and quota-bounded session delegations.
- **Governance.** M-of-N approvals with an expiry height and replay protection.
- **Economics.** Fixed supply with no mint operation, non-transferable reputation (Karma), linear vesting, a constant-product pool and a dataset marketplace.
- **Portable core.** The state machine builds without `tokio`, `axum` or `std::fs`.

The rules are specified in [docs/PROTOCOL.md](docs/PROTOCOL.md).

## Quick start

You need Rust 1.95 or later.

```bash
git clone https://github.com/southwest-ai-labs/swal-chain.git
cd swal-chain
cargo run --bin swal-node -- --devnet --data-dir ./swal-data
```

In another terminal:

```bash
curl http://127.0.0.1:8545/healthz
curl http://127.0.0.1:8545/v1/state/summary
curl http://127.0.0.1:8545/v1/blocks/latest
```

## Repository layout

| Path | Contents | License |
| :--- | :--- | :--- |
| [`src/`](src) | Ledger library and the `swal-node` binary | AGPL-3.0-only |
| [`vault-signer/`](vault-signer) | `swal-vault-signer`, a hybrid signer and local verifier | AGPL-3.0-only |
| [`client/`](client) | `@swal/chain-client`, a TypeScript SDK without dependencies | Apache-2.0 |
| [`tests/`](tests) | Concurrency tests and an end-to-end node test | AGPL-3.0-only |
| [`docs/PROTOCOL.md`](docs/PROTOCOL.md) | Protocol rules and constants | AGPL-3.0-only |

### Cargo features

| Feature | Default | Effect |
| :--- | :--- | :--- |
| `node` | yes | Adds `tokio` and `axum`, and builds `swal-node`. |
| `wasm` | no | Marks a core-only build. Use it with `--no-default-features`. |

## Configuration

Command-line flags take precedence over environment variables.

| Flag | Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--data-dir <PATH>` | `SWAL_DATA_DIR` | `./swal-data` | WAL, snapshots and offline queue. |
| `--listen <ADDR:PORT>` | `SWAL_LISTEN` | `127.0.0.1:8545` | HTTP listen address. |
| `--devnet` | `SWAL_DEVNET` | `false` | Prints the devnet account IDs at startup. |
| | `SWAL_CORS_ORIGINS` | empty | Comma-separated allowed origins. Empty disables CORS. |
| | `SWAL_TX_MAX_PER_SENDER` | `30` | Transactions per sender per window (max 100,000). |
| | `SWAL_TX_MAX_GLOBAL` | `300` | Transactions from all senders per window (max 1,000,000). |
| | `SWAL_TX_WINDOW_SECS` | `60` | Window length in seconds (max 86,400). |
| | `SWAL_TX_MAX_TRACKED_SENDERS` | `1024` | Senders tracked by the limiter (max 65,536). |
| | `SWAL_TX_MAX_OFFLINE_QUEUE` | `1024` | Transactions kept in the offline queue (max 65,536). |

A missing, invalid or zero `SWAL_TX_*` value uses the default. A value above the maximum is reduced to it. These limits apply to `POST /v1/tx` only.

## HTTP API

Request bodies are limited to 256 KiB.

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/healthz` | Node health. `503` when paused or when storage is degraded. |
| `GET` | `/readyz` | Checks the head state root and that storage is writable. |
| `GET` | `/v1/state/summary` | Height, state root, supply, pool reserves and counts. |
| `GET` | `/v1/blocks/latest` | Latest block summary. |
| `GET` | `/v1/blocks/{height}` | Block summary by height. |
| `GET` | `/v1/accounts/{id}` | Nonce, balances, Karma and vesting. `id` is 64 hex characters. |
| `GET` | `/v1/attestations/{batch_hash}` | Attestation record. |
| `GET` | `/v1/marketplace/listings` | Paginated listings. Query: `limit` (1 to 100, default 25), `after`. |
| `GET` | `/v1/marketplace/access/{dataset_id}/{buyer}` | Whether a buyer holds an access receipt. |
| `GET` | `/v1/amm/quote` | Swap quote. Query: `direction` (`SwalToUsdc` or `UsdcToSwal`), `amount_in`. |
| `POST` | `/v1/tx` | Submits a signed transaction. `429` with `Retry-After` when limited. |

## Development

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check --no-default-features --features wasm
npm --prefix client test            # Node.js 22 or later
cargo fetch --locked && cargo build --bin swal-node
python3 tests/ephemeral_swal_node_test.py --skip-build
```

See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

The Rust crates are licensed under [AGPL-3.0-only](LICENSE). The TypeScript client is licensed under [Apache-2.0](client/LICENSE).

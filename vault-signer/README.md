# `swal-vault-signer`

Metal-level hybrid **Ed25519 + NIST FIPS 204 ML-DSA-65** signer and local verifier for `swal-chain`.

## License

`swal-vault-signer` is licensed under **`AGPL-3.0-only`** (`publish = false`; see [`Cargo.toml`](Cargo.toml) and the repository root [`LICENSE`](../LICENSE)).

## Architecture & Role

`swal-vault-signer` depends on the root `swal-chain` crate with:

```toml
swal-chain = { path = "..", default-features = false, features = ["wasm"] }
```

This guarantees binary-exact alignment on canonical types, domain separators, and `ml-dsa = "=0.1.3"` hybrid signature envelopes without pulling `tokio`, `axum`, or `std::fs` into mobile/desktop hardware vault builds.

### Security Invariants

- **Key isolation:** Master Ed25519 and ML-DSA-65 seeds never leave the vault.
- **Scoped PWA delegations:** `create_session_delegation` issues hybrid-signed, height-bounded, quota-bounded `SessionDelegation`s valid strictly for `DelegatedAttestEvent`.
- **Explicit user confirmation:** `sign_chain_tx` requires `user_confirmed == true` for high-value payloads (`TransferSwal`, `TransferUsdc`, `AmmSwap`, `ListDataset`, `BuyDatasetAccess`, `RequestBridgeWithdraw`, `RegisterHybridKey`, `RevokeDelegation`) and rejects protocol-prohibited payloads (`TransferKarma`, `WithdrawIncentivePool`).
- **Local verification:** Verifies `swal-node`'s `GET /v1/state/summary` against local `SwalState` (`verify_state_summary`) and validates `DataMarketplace` `AccessReceipt`s (`verify_access_receipt`).

### Public API Summary ([`src/lib.rs`](src/lib.rs))

- `derive_hybrid_identity` — Derives `AccountId` (Ed25519 public key) and ML-DSA-65 public key (1,952 bytes) from 32-byte seeds.
- `create_session_delegation` / `verify_session_delegation` — Signs and verifies hybrid `SessionDelegation` grants with expiry and quota checks.
- `sign_chain_tx` — Signs `UnverifiedTx` (hybrid or Ed25519) with explicit confirmation and prohibited-payload enforcement.
- `verify_state_summary` — Validates `NodeStateSummary` (`state_root`, `circulating_swal`, `total_burned`, `incentive_pool_swal`, `dataset_count`) against local `SwalState`.
- `verify_access_receipt` — Validates `dataset_id`, `buyer`, and optional `.swalpack` `content_hash` on an `AccessReceipt`.

## Verification Commands

Run from the repository root (offline workspace mode):

```bash
cargo check --workspace --all-targets --offline
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test -p swal-vault-signer --offline
cargo test --workspace --offline
```

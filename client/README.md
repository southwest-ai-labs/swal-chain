# `@swal/chain-client`

Zero-dependency TypeScript/JavaScript SDK for interacting with `swal-node` HTTP RPC endpoints, signing Ed25519 attestations with Web Crypto, and batching offline-first zero-PII operational events.

## License

`@swal/chain-client` is licensed under **`Apache-2.0`** (see [`LICENSE`](LICENSE) and [`package.json`](package.json)). This is distinct from the **`AGPL-3.0-only`** license used by the Rust crates (`swal-chain` and `swal-vault-signer`) in the parent repository.

## Modules & Exports

The package entry point is [`src/index.ts`](src/index.ts) (which re-exports the other modules):

| Module | Key Exports | Purpose |
| :--- | :--- | :--- |
| [`src/index.ts`](src/index.ts) | `SwalChainClient`, `SwalChainClientOptions`, `OfflineQueueStore`, `MemoryQueueStore`, `computeBatchHashHex`, `SubmitTxResult`, `FlushOfflineQueueResult`, `BlockSummary`, `MarketplaceListing`, `MarketplacePage`, `AmmQuote`, `SwapDirection`, `AppSource` | HTTP RPC client for `swal-node` with bounded timeouts, transient `503`/`429` + `Retry-After` backoff handling, idempotent `submitTx`, and atomic offline queue flushing. |
| [`src/batchAttestor.ts`](src/batchAttestor.ts) | `BatchAttestor`, `BatchAttestorConfig`, `OperationalEvent`, `QueuedOperationalEvent`, `BatchAttestInput`, `BatchFlushResult`, `validateOperationalEvent`, `computeBatchHashHex`, `createFizeBatchAttestor`, `createShelfBatchAttestor`, `createGaraGBatchAttestor`, `DEFAULT_BATCH_SIZE` (`25`), `DEFAULT_MAX_AGE_MS` (`15 min`) | Zero-PII operational event batcher that rejects PII fields and floating-point totals, computes deterministic SHA-256 `batch_hash` digests, and flushes by batch size, age, or manual trigger. |
| [`src/queueStores.ts`](src/queueStores.ts) | `QueueStore`, `StorageLike`, `MemoryQueueStore`, `LocalStorageQueueStore`, `IndexedDbQueueStore` | Zero-dependency persistent queue adapters for browsers (`localStorage`, `IndexedDB`) and Node.js with atomic `retireBodies`/`appendIfAbsent` and corrupted JSON quarantine. |
| [`src/signer.ts`](src/signer.ts) | `signAttestation`, `AttestationPayload`, `SignedAttestation` | Deterministic Web Crypto Ed25519 signer for `AttestEvent` transactions matching `swal-chain`'s canonical Rust serialization. |

## Running Tests

Both test suites use Node's built-in test runner (Node 22+ with native TypeScript execution).

`npm test` runs both suites.

From the repository root:

```bash
npm --prefix client test
```

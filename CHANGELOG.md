# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Changed

- **Consensus:** a creator can no longer buy access to its own dataset, and a content hash listed by one creator cannot be listed by another. A devnet whose history contains either case must start from a new genesis.

## [0.5.0] - 2026-12-26

First public version.

### Added

- Deterministic ledger with fixed supply, Karma, vesting, a constant-product pool, an incentive pool and a dataset marketplace.
- Hybrid Ed25519 + ML-DSA-65 signatures and scoped session delegations.
- `swal-node` with a WAL, snapshots, corrupt-entry quarantine and an HTTP API.
- Governance approvals with an expiry height, replay protection and single-use work proofs.
- `swal-vault-signer` and the `@swal/chain-client` TypeScript SDK.

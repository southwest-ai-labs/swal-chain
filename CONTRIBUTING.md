# Contributing

Thanks for your interest. For anything larger than a small fix, open an issue first so we can agree on the approach.

## Pull requests

1. Keep each pull request to one change.
2. Run the checks listed in the [README](README.md#development). CI runs the same ones.
3. Add a regression test for every bug fix. Remove the fix and confirm the test fails.
4. Update [docs/PROTOCOL.md](docs/PROTOCOL.md) when a protocol rule or constant changes, and [CHANGELOG.md](CHANGELOG.md) for anything a user would notice.

## Code rules

- Fail closed. Never use `unwrap_or_default()` or `.ok()` to hide an error in signature checks, balances, vesting or authorization.
- Use checked integer arithmetic. Floating point is not allowed in the ledger.
- `unsafe` code is forbidden, and so are `unwrap`, `expect` and `panic` outside tests.
- A change to signed bytes, the state root or the WAL format needs a new domain tag and a changelog entry.
- Tests use temporary directories and free ports. They never touch existing node data.

## License of contributions

Contributions to the Rust crates are accepted under AGPL-3.0-only. Contributions to `client/` are accepted under Apache-2.0.

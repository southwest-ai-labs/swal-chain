# Security policy

`swal-chain` is experimental devnet software and has not been audited. Only the latest commit on `master` receives fixes.

## Reporting a vulnerability

Please do not open a public issue. Use **[Report a vulnerability](https://github.com/southwest-ai-labs/swal-chain/security/advisories/new)** on GitHub and include:

- the affected commit,
- the steps or a test that reproduces the problem,
- the impact you expect.

## Known limits

These are documented properties of the devnet, not vulnerabilities:

- the genesis and block signing keys are fixed test keys published in the source,
- a single node produces every block, with no consensus,
- read endpoints have no authentication or rate limit.

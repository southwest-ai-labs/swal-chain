# Agent instructions

Read [README.md](README.md) for operation, [docs/PROTOCOL.md](docs/PROTOCOL.md) for protocol rules and [CONTRIBUTING.md](CONTRIBUTING.md) for the code rules. They apply to agents too.

- Run every check in the README's Development section before you propose a change, and report the real output.
- The code and tests define the behavior. If a document disagrees, fix the document.
- Start test nodes on a free port with a temporary data directory. Do not use port 8545.
- Do not weaken a test, a lint or a limit to make a check pass.
- Do not commit data directories, logs, keys or `.env` files.

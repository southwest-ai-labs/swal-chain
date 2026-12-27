#!/usr/bin/env python3
"""Ephemeral loopback E2E test for the `swal-node` binary (devnet mode).

Isolation guarantees
--------------------
* Only ever spawns the locally built `swal-node` as a child on 127.0.0.1
  with a free ephemeral port (never 8545, the host's real service) and a
  fresh temporary data directory. Teardown signals only its own child PID.
* Read-only with respect to the repository sources: the build runs
  `cargo build --offline --bin swal-node` (always offline, never downloads), which touches only
  the git-ignored `target/` directory. No repo file is edited/staged by it.
* The devnet fixture `client/test/attest-event.json` is signed by the
  seed `[20u8; 32]` account, which exists in the RPC unit-test genesis
  but NOT in the `swal-node --devnet` genesis (Fi'ze/Shelf/Gara-G are
  seeds 10/11/12). The script proves that mismatch on the live node
  (HTTP 400, height unchanged), then deterministically adapts: it signs
  the *same* payload (app/batch_hash/record_count/timestamp) with the
  devnet Fi'ze key `[10u8; 32]` using the canonical SWAL_TX_V2 bytes
  (src/crypto.rs) and expects that attestation to commit at height 1.
* Phase 2 (marketplace, after the Phase-1 restart): proves access is
  denied before purchase (HTTP 404 on
  `GET /v1/marketplace/access/{dataset_id}/{buyer}`, and a buy submitted
  before listing is rejected), publishes a `ListDataset` (creator Fi'ze
  seed 10), buys it with `BuyDatasetAccess` (buyer Shelf seed 11), and
  verifies the receipt fields, the 90/8/2 split, duplicate-buy rejection
  (409) and persistence of listing+receipt across a second restart.
  The new-variant transactions are signed by the *Rust* signer
  (`UnverifiedTx::sign_ed25519`, src/crypto.rs): this script generates a
  tiny harness crate under its own temp dir (path-depending on this repo,
  built offline) instead of extending the pure-Python
  Ed25519 above with new hand-rolled canonical encodings. The Python
  signer is retained only for the Phase-1 attestation fixture check.

Future Xavier consumer of this receipt (not run here): a Xavier-side
test must treat `GET /v1/marketplace/access/{dataset_id}/{buyer}` as the
only gate -- release decryption keys / sandbox access iff HTTP 200,
`has_access is true`, and `receipt.{dataset_id,buyer,content_hash}`
match the values pinned in its fixture, `receipt.price_paid_swal`
equals the listing price, and `receipt.purchased_at_height` is <= the
node's current height. HTTP 404 (`has_access is false`) means deny;
never fail open on transport errors (retry/deny, do not grant).

Run:  python3 tests/ephemeral_swal_node_test.py [--skip-build] [--keep-dir]
Exit: 0 = all checks passed, 1 = failure (node logs are printed).
"""

import argparse
import hashlib
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

CHAIN_ID = 202603
DEVNET_FIZE_SEED = bytes([10] * 32)
DEVNET_AUTH1_SEED = bytes([1] * 32)
FIXTURE_SEED = bytes([20] * 32)  # signer of client/test/attest-event.json
DEVNET_FIZE_SWAL = 1_000_000_000_000
DEVNET_FIZE_USDC = 250_000_000_000
DEVNET_AMM_SWAL = 10_000_000_000_000
DEVNET_AMM_USDC = 2_000_000_000_000
DEVNET_POOL_SWAL = 100_000_000_000_000
DEVNET_CIRCULATING = 163_000_000_000_000  # amm + pool + 3 operators + team vesting
DEVNET_SHELF_SEED = bytes([11] * 32)  # buyer in Phase 2
DEVNET_OPERATOR_SWAL = 1_000_000_000_000  # same genesis funding as Fi'ze
SWAL_UNIT = 1_000_000
# Phase-2 marketplace fixture (mirrors rpc.rs marketplace test domains).
DATASET_ID_HEX = hashlib.sha256(b"XAVIER_DS" + b"embeddings-latam-pos-v1").hexdigest()
CONTENT_HASH_HEX = hashlib.sha256(b"XAVIER_PACK" + b"swalpack-cbor-zstd-payload").hexdigest()
DATASET_PRICE_MICRO = 500 * SWAL_UNIT
DATASET_CREATOR_MICRO = 450 * SWAL_UNIT  # 90% (remainder-to-creator rule)
DATASET_BURN_MICRO = 40 * SWAL_UNIT  # 8%
DATASET_POOL_MICRO = 10 * SWAL_UNIT  # 2%
RESOURCE_KIND = "embeddings"


# --------------------------------------------------------------------------
# Minimal RFC 8032 Ed25519 (pure stdlib) -- needed because the test
# environment has no `cryptography`/`nacl` module. Verified below by
# reproducing the committed JS fixture signature byte-for-byte.
# --------------------------------------------------------------------------
_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493


def _inv(x: int) -> int:
    return pow(x, _Q - 2, _Q)


_D = (-121665 * _inv(121666)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_D * y * y + 1) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * _inv(5)) % _Q
_B = [_xrecover(_BY) % _Q, _BY % _Q]


def _edwards(p, qpt):
    x1, y1 = p
    x2, y2 = qpt
    return [
        (x1 * y2 + x2 * y1) * _inv(1 + _D * x1 * x2 * y1 * y2) % _Q,
        (y1 * y2 + x1 * x2) * _inv(1 - _D * x1 * x2 * y1 * y2) % _Q,
    ]


def _scalarmult(p, e: int):
    qpt = [0, 1]
    cur = list(p)
    while e > 0:
        if e & 1:
            qpt = _edwards(qpt, cur)
        cur = _edwards(cur, cur)
        e >>= 1
    return qpt


def _encode_int(y: int) -> bytes:
    return y.to_bytes(32, "little")


def _encode_point(p) -> bytes:
    x, y = p
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def _hint(m: bytes) -> int:
    h = hashlib.sha512(m).digest()
    return sum(2**i * ((h[i // 8] >> (i % 8)) & 1) for i in range(512))


def ed25519_public_key(seed32: bytes) -> bytes:
    h = hashlib.sha512(seed32).digest()
    a = 2**254 + sum(2**i * ((h[i // 8] >> (i % 8)) & 1) for i in range(3, 254))
    return _encode_point(_scalarmult(_B, a))


def ed25519_sign(seed32: bytes, msg: bytes) -> tuple[bytes, bytes]:
    h = hashlib.sha512(seed32).digest()
    a = 2**254 + sum(2**i * ((h[i // 8] >> (i % 8)) & 1) for i in range(3, 254))
    pub = _encode_point(_scalarmult(_B, a))
    r = _hint(h[32:64] + msg) % _L
    r_enc = _encode_point(_scalarmult(_B, r))
    s = (r + _hint(r_enc + pub + msg) * a) % _L
    return pub, r_enc + _encode_int(s)


def attest_signing_bytes(sender_hex: str, nonce: int, payload: dict) -> bytes:
    """Canonical SWAL_TX_V2 bytes for TxPayload::AttestEvent (crypto.rs)."""
    app_code = {"Fize": 0, "Shelf": 1, "GaraG": 2}[payload["app"]]
    return (
        b"SWAL_TX_V2"
        + CHAIN_ID.to_bytes(8, "little")
        + bytes.fromhex(sender_hex)
        + nonce.to_bytes(8, "little")
        + bytes([0x04, app_code])
        + bytes.fromhex(payload["batch_hash"])
        + int(payload["record_count"]).to_bytes(4, "little")
        + int(payload["event_timestamp"]).to_bytes(8, "little")
    )


def sign_attestation(seed32: bytes, nonce: int, payload: dict) -> dict:
    # Sender is derived from the seed, so build the message with it first.
    pub_hex = ed25519_public_key(seed32).hex()
    pub, sig = ed25519_sign(seed32, attest_signing_bytes(pub_hex, nonce, payload))
    return {
        "sender": pub_hex,
        "nonce": nonce,
        "payload": {"AttestEvent": payload},
        "signature": {"Ed25519Strict": {"signature": list(sig)}},
    }


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------
CHECKS = 0


def check(cond: bool, label: str, evidence: str = "") -> None:
    global CHECKS
    CHECKS += 1
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {label}" + (f" :: {evidence}" if evidence else ""), flush=True)
    if not cond:
        raise AssertionError(label)


def http_json(method: str, url: str, body=None):
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode() or "{}")
    except urllib.error.HTTPError as err:
        raw = err.read().decode()
        try:
            return err.code, json.loads(raw or "{}")
        except json.JSONDecodeError:
            return err.code, {"raw": raw}


def free_port() -> int:
    while True:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        if port != 8545:  # never hand out the host service port, even by chance
            return port


def close_child_log(proc: subprocess.Popen) -> None:
    """Close the child's log handle (idempotent; attached by start_node)."""
    log_file = getattr(proc, "_log_file", None)
    if log_file is not None:
        try:
            log_file.close()
        except Exception:
            pass


def stop_node(proc: subprocess.Popen, label: str) -> int:
    # The child's log handle is closed on EVERY exit path — normal stops
    # included — not only in main's teardown finally.
    try:
        if proc.poll() is not None:
            return proc.returncode
        proc.send_signal(signal.SIGTERM)  # only our own child PID
        try:
            rc = proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = proc.wait(timeout=10)
        print(f"[info] {label} exited rc={rc}", flush=True)
        return rc
    finally:
        close_child_log(proc)


def wait_health(base: str, proc: subprocess.Popen, timeout: float) -> dict:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"node exited early rc={proc.returncode}")
        try:
            status, body = http_json("GET", f"{base}/healthz")
            if status == 200:
                return body
            last = (status, body)
        except Exception as err:  # not listening yet
            last = str(err)
        time.sleep(0.25)
    raise RuntimeError(f"healthz not ready within {timeout}s: {last}")


def start_node(binary: Path, data_dir: Path, port: int, log_path: Path,
               repo: Path) -> subprocess.Popen:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_file = open(log_path, "ab")
    try:
        proc = subprocess.Popen(
            [str(binary), "--devnet", "--data-dir", str(data_dir),
             "--listen", f"127.0.0.1:{port}"],
            cwd=str(repo), stdin=subprocess.DEVNULL, stdout=log_file,
            stderr=subprocess.STDOUT,
        )
    except Exception:
        log_file.close()
        raise
    proc._log_file = log_file  # type: ignore[attr-defined]
    return proc


def verify_wal(data_dir: Path, expected_lines: int) -> list:
    wal_path = data_dir / "wal.jsonl"
    check(wal_path.is_file(), "WAL file exists", str(wal_path))
    lines = [ln for ln in wal_path.read_text().splitlines() if ln.strip()]
    check(len(lines) == expected_lines, f"WAL has {expected_lines} entries",
          f"lines={len(lines)}")
    blocks = []
    for idx, line in enumerate(lines):
        entry = json.loads(line)
        canonical = json.dumps(entry["block"], separators=(",", ":"),
                               ensure_ascii=False).encode()
        digest = hashlib.sha256(b"SWAL_WAL_ENTRY_V2" + canonical).hexdigest()
        check(digest == entry["checksum"], f"WAL entry {idx} checksum",
              f"height={entry['block']['header']['height']}")
        blocks.append(entry["block"])
    # Genesis snapshot checksum (SWAL_SNAPSHOT_V2 domain, storage.rs).
    snap0 = json.loads((data_dir / "snapshots" / "snap_0.json").read_text())
    canonical = json.dumps(snap0["state"], separators=(",", ":"),
                           ensure_ascii=False).encode()
    digest = hashlib.sha256(
        b"SWAL_SNAPSHOT_V2" + int(snap0["height"]).to_bytes(8, "little") + canonical
    ).hexdigest()
    check(digest == snap0["checksum"], "snapshot_0 checksum verified")
    return blocks


def run_cargo_offline(cwd: Path, *cargo_args: str) -> subprocess.CompletedProcess:
    """Build strictly offline with `cargo --offline`. Never downloads (argv `--offline` + env belt)."""
    cmd = ["cargo", *cargo_args]
    print(f"[info] building offline via: {' '.join(cmd)} (cwd={cwd})", flush=True)
    env = dict(os.environ, CARGO_NET_OFFLINE="1")
    return subprocess.run(cmd, cwd=str(cwd), env=env, text=True,
                          capture_output=True, timeout=900)


def build_binary(repo: Path, binary: Path) -> None:
    proc = run_cargo_offline(repo, "build", "--offline", "--bin", "swal-node")
    tail = "\n".join((proc.stdout + proc.stderr).splitlines()[-5:])
    print(tail, flush=True)
    check(proc.returncode == 0, "offline build of swal-node",
          f"rc={proc.returncode}")
    check(binary.is_file() and os.access(binary, os.X_OK),
          "swal-node binary present", str(binary))


# --------------------------------------------------------------------------
# Rust signer harness (Phase 2): a throwaway crate generated under the
# test temp dir at runtime, path-depending on this repo. It reuses the
# canonical `UnverifiedTx::sign_ed25519` (src/crypto.rs) so ListDataset /
# BuyDatasetAccess bytes+signatures come from Rust, not new Python crypto.
# --------------------------------------------------------------------------
_SIGNER_MAIN_RS = r'''
use std::env;

use ed25519_dalek::SigningKey;
use swal_chain::{ChainId, Hash32, MicroSwal, Nonce, TxPayload, UnverifiedTx};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 5 {
        return Err("usage: signer <seed_byte> <nonce> list|buy ...".into());
    }
    let seed: u8 = args[1].parse()?;
    let nonce: u64 = args[2].parse()?;
    let signing_key = SigningKey::from_bytes(&[seed; 32]);
    let payload = match args[3].as_str() {
        "list" => TxPayload::ListDataset {
            dataset_id: Hash32::from_hex(&args[4])?,
            content_hash: Hash32::from_hex(&args[5])?,
            price_swal: MicroSwal::new(args[6].parse::<u128>()?),
            resource_kind: args[7].clone(),
        },
        "buy" => TxPayload::BuyDatasetAccess {
            dataset_id: Hash32::from_hex(&args[4])?,
        },
        other => return Err(format!("unknown variant: {other}").into()),
    };
    let tx = UnverifiedTx::sign_ed25519(
        ChainId::new(202603),
        &signing_key,
        Nonce::new(nonce),
        payload,
    );
    println!("{}", serde_json::to_string(&tx)?);
    Ok(())
}
'''


def build_rust_signer(repo: Path, tmp_root: Path) -> Path:
    signer_dir = tmp_root / "signer"
    (signer_dir / "src").mkdir(parents=True, exist_ok=True)
    (signer_dir / "src" / "main.rs").write_text(_SIGNER_MAIN_RS)
    (signer_dir / "Cargo.toml").write_text(
        "[package]\n"
        'name = "swal-ephemeral-signer"\n'
        'version = "0.1.0"\n'
        'edition = "2021"\n\n'
        "[dependencies]\n"
        f'swal-chain = {{ path = {json.dumps(str(repo))}, default-features = false }}\n'
        'ed25519-dalek = "2.1"\n'
        'serde_json = "1.0"\n'
    )
    repo_lock = repo / "Cargo.lock"
    if repo_lock.is_file():
        shutil.copy2(repo_lock, signer_dir / "Cargo.lock")
    proc = run_cargo_offline(signer_dir, "build", "--offline")
    tail = "\n".join((proc.stdout + proc.stderr).splitlines()[-5:])
    print(tail, flush=True)
    check(proc.returncode == 0, "offline Rust signer build",
          f"rc={proc.returncode}")
    binary = signer_dir / "target" / "debug" / "swal-ephemeral-signer"
    check(binary.is_file() and os.access(binary, os.X_OK),
          "Rust signer binary present (in temp dir only)")
    return binary


def rust_sign_tx(signer_bin: Path, seed32: bytes, nonce: int, *args: str) -> dict:
    """Sign one tx variant with the Rust harness; cross-check the sender
    against the (already fixture-verified) Python pubkey derivation."""
    proc = subprocess.run(
        [str(signer_bin), str(seed32[0]), str(nonce), *args],
        text=True, capture_output=True, timeout=60)
    check(proc.returncode == 0, f"Rust signer produced tx (variant={args[0]})",
          (proc.stderr or proc.stdout).strip()[-140:])
    tx = json.loads(proc.stdout.strip().splitlines()[-1])
    expected_sender = ed25519_public_key(seed32).hex()
    check(tx.get("sender") == expected_sender,
          "Rust signer sender == python-derived pubkey",
          f"sender={str(tx.get('sender'))[:8]}... seed_byte={seed32[0]}")
    check(tx.get("nonce") == nonce, "Rust signer tx carries requested nonce",
          f"nonce={tx.get('nonce')}")
    return tx


# --------------------------------------------------------------------------
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-build", action="store_true",
                        help="reuse target/debug/swal-node as-is")
    parser.add_argument("--keep-dir", action="store_true",
                        help="keep the temporary data dir after the run")
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--port", type=int, default=0,
                        help="loopback port (0 = auto-allocate a free one)")
    args = parser.parse_args()

    # Validate the port BEFORE creating any temp dir, so a refusal here can
    # never leak it (and never touches the host service on 8545).
    if args.port == 8545:
        parser.error("refusing port 8545 (host service)")
    if not 0 <= args.port <= 65535:
        parser.error("port must be between 0 and 65535 (0 = auto-allocate)")

    repo = Path(__file__).resolve().parent.parent
    binary = repo / "target" / "debug" / "swal-node"
    fixture_path = repo / "client" / "test" / "attest-event.json"

    tmp_root = Path(tempfile.mkdtemp(prefix="swal-node-e2e-"))
    data_dir = tmp_root / "data"
    port = args.port or free_port()
    base = f"http://127.0.0.1:{port}"
    proc = None
    proc2 = None
    proc3 = None
    try:
        # Hard isolation fences: never the host service (8545 / real data dir).
        # Inside the try so a failure still runs the cleanup in `finally`.
        assert port != 8545, "refusing port 8545 (host service)"
        assert str(data_dir.resolve()).startswith(
            str(Path(tempfile.gettempdir()).resolve())), "data dir must be in temp"
        assert ".local/share/swal-node" not in str(data_dir)
        print(f"[info] repo={repo} binary={binary}", flush=True)
        print(f"[info] tmp={tmp_root} base={base}", flush=True)
        if not args.skip_build:
            build_binary(repo, binary)
        else:
            check(binary.is_file(), "existing binary reused (--skip-build)")

        # -- 0. Pure-Python signer must reproduce the JS fixture exactly.
        fixture = json.loads(fixture_path.read_text())
        fx_payload = fixture["payload"]["AttestEvent"]
        reproduced = sign_attestation(
            FIXTURE_SEED, int(fixture["nonce"]), fx_payload)
        check(reproduced == fixture,
              "pure-python Ed25519 reproduces committed fixture (seed [20;32])",
              f"sender={fixture['sender']}")

        # -- 1. First start: health + ready + genesis reads.
        proc = start_node(binary, data_dir, port, tmp_root / "node-1.log", repo)
        health = wait_health(base, proc, args.timeout)
        check(health.get("mode") == "Normal" and health.get("height") == 0,
              "/healthz Normal at genesis", json.dumps(health)[:160])

        status, ready = http_json("GET", f"{base}/readyz")
        check(status == 200 and ready.get("ready") is True
              and ready.get("height") == 0,
              "/readyz ready at height 0", json.dumps(ready)[:160])

        status, summary = http_json("GET", f"{base}/v1/state/summary")
        check(status == 200 and summary["height"] == 0
              and summary["dataset_count"] == 0
              and summary["attestation_count"] == 0
              and summary["amm_reserve_swal"] == DEVNET_AMM_SWAL
              and summary["amm_reserve_usdc"] == DEVNET_AMM_USDC
              and summary["incentive_pool_swal"] == DEVNET_POOL_SWAL
              and summary["circulating_swal"] == DEVNET_CIRCULATING
              and summary["state_root"] == ready["state_root"],
              "genesis state summary matches devnet constants",
              f"root={summary['state_root'][:16]}... circ={summary['circulating_swal']}")

        status, latest = http_json("GET", f"{base}/v1/blocks/latest")
        status0, block0 = http_json("GET", f"{base}/v1/blocks/0")
        expected_proposer = ed25519_public_key(DEVNET_AUTH1_SEED).hex()
        check(status == 200 and status0 == 200 and latest == block0
              and latest["height"] == 0 and latest["tx_count"] == 0
              and latest["prev_hash"] == "00" * 32
              and latest["proposer"] == expected_proposer
              and latest["timestamp"] == 1_700_000_000,
              "genesis block via /v1/blocks/latest == /v1/blocks/0",
              f"hash={latest['hash'][:16]}... proposer={latest['proposer'][:16]}...")
        status, missing = http_json("GET", f"{base}/v1/blocks/9999")
        check(status == 404, "missing block height -> 404", json.dumps(missing))

        fize_hex = ed25519_public_key(DEVNET_FIZE_SEED).hex()
        status, fize = http_json("GET", f"{base}/v1/accounts/{fize_hex}")
        check(status == 200 and fize["is_verified_operator"] is True
              and fize["nonce"] == 0
              and fize["swal_balance"] == DEVNET_FIZE_SWAL
              and fize["usdc_balance"] == DEVNET_FIZE_USDC
              and fize["karma"] == 1000,
              "devnet Fi'ze genesis account funded + verified",
              f"account={fize_hex[:16]}... balance={fize['swal_balance']}")

        # -- 2. Fixture mismatch evidence, then deterministic adaptation.
        status, fx_acc = http_json(
            "GET", f"{base}/v1/accounts/{fixture['sender']}")
        check(fx_acc.get("is_verified_operator") is False
              and fx_acc.get("swal_balance") == 0,
              "fixture sender [20;32] is NOT a devnet genesis account",
              f"sender={fixture['sender'][:16]}... operator="
              f"{fx_acc.get('is_verified_operator')}")

        status, resp = http_json("POST", f"{base}/v1/tx", fixture)
        check(status == 400, "committed fixture rejected on devnet node (400)",
              f"resp={json.dumps(resp)[:140]}")
        status, summary = http_json("GET", f"{base}/v1/state/summary")
        check(summary["height"] == 0 and summary["attestation_count"] == 0,
              "rejected fixture left height/attestations unchanged")

        adapted = sign_attestation(DEVNET_FIZE_SEED, 0, fx_payload)
        check(adapted["sender"] == fize_hex,
              "adapted attestation signer == devnet Fi'ze account")
        status, resp = http_json("POST", f"{base}/v1/tx", adapted)
        check(status == 200 and resp.get("queued") is False
              and resp.get("height") == 1 and resp.get("block_hash"),
              "adapted devnet attestation commits at height 1",
              f"block={str(resp.get('block_hash'))[:16]}...")
        block1_hash = resp["block_hash"]

        status, lookup = http_json(
            "GET", f"{base}/v1/attestations/{fx_payload['batch_hash']}")
        check(status == 200 and lookup.get("attested") is True
              and lookup["record"]["submitter"] == fize_hex
              and lookup["record"]["record_count"] == fx_payload["record_count"],
              "attestation lookup returns committed record",
              json.dumps(lookup.get("record"))[:160])

        status, latest = http_json("GET", f"{base}/v1/blocks/latest")
        check(latest["height"] == 1 and latest["tx_count"] == 1
              and latest["hash"] == block1_hash,
              "latest block is the attestation block",
              f"hash={latest['hash'][:16]}...")
        _, height1_root = http_json("GET", f"{base}/readyz")
        state_root_h1 = height1_root["state_root"]

        # -- 3. Graceful shutdown + WAL verification, then restart.
        rc = stop_node(proc, "first node")
        proc = None
        check(rc == 0, "first node graceful SIGTERM exit 0", f"rc={rc}")
        blocks = verify_wal(data_dir, expected_lines=2)
        check([b["header"]["height"] for b in blocks] == [0, 1]
              and blocks[1]["hash"] == block1_hash,
              "WAL blocks are [genesis, attestation] in order")

        proc2 = start_node(binary, data_dir, port, tmp_root / "node-2.log", repo)
        health = wait_health(base, proc2, args.timeout)
        check(health.get("height") == 1,
              "restarted node recovers height 1 from WAL",
              json.dumps(health)[:160])
        status, ready = http_json("GET", f"{base}/readyz")
        check(status == 200 and ready.get("ready") is True
              and ready.get("height") == 1
              and ready.get("state_root") == state_root_h1,
              "restarted /readyz ready with identical state_root",
              f"root={ready.get('state_root', '')[:16]}...")
        status, lookup = http_json(
            "GET", f"{base}/v1/attestations/{fx_payload['batch_hash']}")
        check(status == 200 and lookup.get("attested") is True,
              "attestation still visible after restart")
        status, fize = http_json("GET", f"{base}/v1/accounts/{fize_hex}")
        check(fize.get("nonce") == 1,
              "Fi'ze nonce persisted across restart (1)",
              f"nonce={fize.get('nonce')}")
        blocks = verify_wal(data_dir, expected_lines=2)
        log2 = (tmp_root / "node-2.log").read_text(errors="replace")
        check("recovered WAL at height=1" in log2,
              "restart log reports WAL recovery at height=1")

        # -- 4. Phase 2 (marketplace) on the restarted node, height 1.
        # Signer built in tmp via Rust `UnverifiedTx::sign_ed25519` (no new
        # Python canonical encodings for ListDataset/BuyDatasetAccess).
        signer_bin = build_rust_signer(repo, tmp_root)

        shelf_hex = ed25519_public_key(DEVNET_SHELF_SEED).hex()
        status, shelf = http_json("GET", f"{base}/v1/accounts/{shelf_hex}")
        check(status == 200 and shelf["nonce"] == 0
              and shelf["swal_balance"] == DEVNET_OPERATOR_SWAL
              and shelf["is_verified_operator"] is True,
              "devnet Shelf (buyer) genesis account funded, nonce 0",
              f"account={shelf_hex[:8]}... balance={shelf.get('swal_balance')}")
        status, fize_now = http_json("GET", f"{base}/v1/accounts/{fize_hex}")
        status, summary = http_json("GET", f"{base}/v1/state/summary")
        creator_before = fize_now["swal_balance"]
        buyer_before = shelf["swal_balance"]
        pool_before = summary["incentive_pool_swal"]
        burned_before = summary["total_burned"]
        circulating_before = summary["circulating_swal"]
        check(creator_before == DEVNET_FIZE_SWAL and fize_now["nonce"] == 1
              and summary["dataset_count"] == 0
              and summary["height"] == 1,
              "pre-marketplace snapshots: Fi'ze nonce 1, no datasets",
              f"creator={creator_before} pool={pool_before} burned={burned_before}")

        access_url = f"{base}/v1/marketplace/access/{DATASET_ID_HEX}/{shelf_hex}"
        status, denied = http_json("GET", access_url)
        check(status == 404 and denied.get("has_access") is False
              and denied.get("receipt") is None,
              "access DENIED before listing/purchase (404)",
              f"dataset={DATASET_ID_HEX[:8]}... buyer={shelf_hex[:8]}...")

        buy_tx = rust_sign_tx(signer_bin, DEVNET_SHELF_SEED, 0,
                              "buy", DATASET_ID_HEX)
        status, resp = http_json("POST", f"{base}/v1/tx", buy_tx)
        check(status == 404,
              "buy before listing rejected (404 DatasetNotFound)",
              f"resp={json.dumps(resp)[:120]}")
        status, summary = http_json("GET", f"{base}/v1/state/summary")
        status, shelf = http_json("GET", f"{base}/v1/accounts/{shelf_hex}")
        check(summary["height"] == 1 and summary["dataset_count"] == 0
              and shelf["nonce"] == 0,
              "rejected early buy left height/datasets/nonce unchanged")

        list_tx = rust_sign_tx(
            signer_bin, DEVNET_FIZE_SEED, 1, "list",
            DATASET_ID_HEX, CONTENT_HASH_HEX,
            str(DATASET_PRICE_MICRO), RESOURCE_KIND)
        check(list_tx["sender"] == fize_hex
              and list_tx["payload"]["ListDataset"]["dataset_id"] == DATASET_ID_HEX
              and list_tx["payload"]["ListDataset"]["content_hash"] == CONTENT_HASH_HEX
              and list_tx["payload"]["ListDataset"]["price_swal"] == DATASET_PRICE_MICRO
              and list_tx["payload"]["ListDataset"]["resource_kind"] == RESOURCE_KIND,
              "Rust-signed ListDataset payload matches fixture",
              f"price={DATASET_PRICE_MICRO}")
        status, resp = http_json("POST", f"{base}/v1/tx", list_tx)
        check(status == 200 and resp.get("queued") is False
              and resp.get("height") == 2 and resp.get("block_hash"),
              "ListDataset commits at height 2",
              f"block={str(resp.get('block_hash'))[:16]}...")
        list_block_hash = resp["block_hash"]

        status, page = http_json(
            "GET", f"{base}/v1/marketplace/listings?limit=10")
        rows = [r for r in page.get("listings", [])
                if r.get("dataset_id") == DATASET_ID_HEX]
        check(status == 200 and len(rows) == 1
              and rows[0]["creator"] == fize_hex
              and rows[0]["content_hash"] == CONTENT_HASH_HEX
              and rows[0]["price_swal"] == str(DATASET_PRICE_MICRO)
              and rows[0]["resource_kind"] == RESOURCE_KIND
              and rows[0]["listed_at_height"] == 2,
              "listing visible via /v1/marketplace/listings at height 2",
              f"creator={rows[0]['creator'][:8]}..." if rows else "no row")
        status, summary = http_json("GET", f"{base}/v1/state/summary")
        check(summary["dataset_count"] == 1 and summary["height"] == 2,
              "state summary dataset_count=1 after listing")

        status, denied = http_json("GET", access_url)
        check(status == 404 and denied.get("has_access") is False
              and denied.get("receipt") is None,
              "access still DENIED after listing, before purchase (404)")

        # Same pre-signed buy_tx (nonce 0 still valid: early buy was rejected).
        status, resp = http_json("POST", f"{base}/v1/tx", buy_tx)
        check(status == 200 and resp.get("queued") is False
              and resp.get("height") == 3 and resp.get("block_hash"),
              "BuyDatasetAccess commits at height 3",
              f"block={str(resp.get('block_hash'))[:16]}...")
        buy_block_hash = resp["block_hash"]

        status, granted = http_json("GET", access_url)
        receipt = granted.get("receipt") or {}
        check(status == 200 and granted.get("has_access") is True
              and receipt.get("dataset_id") == DATASET_ID_HEX
              and receipt.get("buyer") == shelf_hex
              and receipt.get("content_hash") == CONTENT_HASH_HEX
              and receipt.get("price_paid_swal") == DATASET_PRICE_MICRO
              and receipt.get("purchased_at_height") == 3,
              "receipt granted after purchase with exact fields",
              f"price_paid={receipt.get('price_paid_swal')} "
              f"at_height={receipt.get('purchased_at_height')}")

        status, fize_now = http_json("GET", f"{base}/v1/accounts/{fize_hex}")
        status, shelf = http_json("GET", f"{base}/v1/accounts/{shelf_hex}")
        status, summary = http_json("GET", f"{base}/v1/state/summary")
        check(fize_now["swal_balance"] == creator_before + DATASET_CREATOR_MICRO
              and fize_now["nonce"] == 2
              and shelf["swal_balance"] == buyer_before - DATASET_PRICE_MICRO
              and shelf["nonce"] == 1
              and summary["total_burned"] == burned_before + DATASET_BURN_MICRO
              and summary["incentive_pool_swal"] == pool_before + DATASET_POOL_MICRO
              and summary["circulating_swal"] == circulating_before - DATASET_BURN_MICRO,
              "90/8/2 split applied (creator/burn/pool), nonces 2/1",
              f"creator_delta=+{DATASET_CREATOR_MICRO} burn=+{DATASET_BURN_MICRO} "
              f"pool=+{DATASET_POOL_MICRO}")

        dup_buy_tx = rust_sign_tx(signer_bin, DEVNET_SHELF_SEED, 1,
                                  "buy", DATASET_ID_HEX)
        status, resp = http_json("POST", f"{base}/v1/tx", dup_buy_tx)
        check(status == 409,
              "duplicate purchase rejected (409 AlreadyPurchased)",
              f"resp={json.dumps(resp)[:120]}")
        status, summary = http_json("GET", f"{base}/v1/state/summary")
        check(summary["height"] == 3 and summary["dataset_count"] == 1,
              "rejected duplicate left height/datasets unchanged")
        _, height3_root = http_json("GET", f"{base}/readyz")
        state_root_h3 = height3_root["state_root"]

        # -- 5. Second graceful shutdown + WAL, then restart persistence.
        rc = stop_node(proc2, "marketplace node")
        proc2 = None
        check(rc == 0, "marketplace node graceful SIGTERM exit 0", f"rc={rc}")
        blocks = verify_wal(data_dir, expected_lines=4)
        check([b["header"]["height"] for b in blocks] == [0, 1, 2, 3]
              and blocks[1]["hash"] == block1_hash
              and blocks[2]["hash"] == list_block_hash
              and blocks[3]["hash"] == buy_block_hash,
              "WAL blocks are [genesis, attestation, list, buy] in order",
              f"list={list_block_hash[:16]}... buy={buy_block_hash[:16]}...")

        proc3 = start_node(binary, data_dir, port, tmp_root / "node-3.log", repo)
        health = wait_health(base, proc3, args.timeout)
        check(health.get("height") == 3,
              "second restart recovers height 3 from WAL",
              json.dumps(health)[:160])
        status, ready = http_json("GET", f"{base}/readyz")
        check(status == 200 and ready.get("ready") is True
              and ready.get("height") == 3
              and ready.get("state_root") == state_root_h3,
              "after restart /readyz ready with identical state_root (h3)",
              f"root={ready.get('state_root', '')[:16]}...")
        status, granted = http_json("GET", access_url)
        receipt = granted.get("receipt") or {}
        check(status == 200 and granted.get("has_access") is True
              and receipt.get("dataset_id") == DATASET_ID_HEX
              and receipt.get("buyer") == shelf_hex
              and receipt.get("content_hash") == CONTENT_HASH_HEX
              and receipt.get("price_paid_swal") == DATASET_PRICE_MICRO
              and receipt.get("purchased_at_height") == 3,
              "receipt persists across restart (Xavier gate still grants)")
        status, page = http_json(
            "GET", f"{base}/v1/marketplace/listings?limit=10")
        check(status == 200 and page.get("listings")
              and page["listings"][0]["dataset_id"] == DATASET_ID_HEX,
              "listing persists across restart")
        status, fize_now = http_json("GET", f"{base}/v1/accounts/{fize_hex}")
        status, shelf = http_json("GET", f"{base}/v1/accounts/{shelf_hex}")
        check(fize_now.get("nonce") == 2 and shelf.get("nonce") == 1
              and fize_now["swal_balance"] == creator_before + DATASET_CREATOR_MICRO
              and shelf["swal_balance"] == buyer_before - DATASET_PRICE_MICRO,
              "creator/buyer nonces+balances persist across restart",
              f"fize_nonce={fize_now.get('nonce')} shelf_nonce={shelf.get('nonce')}")
        status, summary = http_json("GET", f"{base}/v1/state/summary")
        check(summary["height"] == 3 and summary["dataset_count"] == 1
              and summary["attestation_count"] == 1
              and summary["total_burned"] == burned_before + DATASET_BURN_MICRO
              and summary["incentive_pool_swal"] == pool_before + DATASET_POOL_MICRO,
              "state summary after restart preserves marketplace totals")
        blocks = verify_wal(data_dir, expected_lines=4)
        log3 = (tmp_root / "node-3.log").read_text(errors="replace")
        check("recovered WAL at height=3" in log3,
              "second restart log reports WAL recovery at height=3")

        rc = stop_node(proc3, "second-restart node")
        proc3 = None
        check(rc == 0, "second-restart node graceful SIGTERM exit 0", f"rc={rc}")

        print(f"RESULT: PASS ({CHECKS} checks) base={base} tmp={tmp_root}",
              flush=True)
        print("XAVIER CONSUMPTION: gate on GET /v1/marketplace/access/"
              "{dataset_id}/{buyer} -- grant keys/access iff 200 && "
              "has_access && receipt dataset/buyer/content_hash match the "
              "pinned fixture && price_paid == listing price; 404 = deny, "
              "transport error = retry/deny (never fail open).", flush=True)
        return 0
    except Exception as err:
        print(f"RESULT: FAIL after {CHECKS} checks: {err}", flush=True)
        for name in ("node-1.log", "node-2.log", "node-3.log"):
            log_path = tmp_root / name
            if log_path.is_file():
                lines = log_path.read_text(errors="replace").splitlines()[-15:]
                print(f"--- {name} (tail) ---\n" + "\n".join(lines), flush=True)
        return 1
    finally:
        # Per-child containment: a failing stop (e.g. wait timeout after
        # SIGKILL) must never skip the remaining children, the log closes,
        # or the temp-dir removal below.
        for child in (proc, proc2, proc3):
            if child is None:
                continue
            try:
                if child.poll() is None:  # poll() also reaps an exited child
                    stop_node(child, "teardown")
            except Exception as err:
                print(f"[info] teardown stop failed (continuing): {err}", flush=True)
            finally:
                close_child_log(child)
        if args.keep_dir:
            print(f"[info] keeping temp dir: {tmp_root}", flush=True)
        else:
            shutil.rmtree(tmp_root, ignore_errors=True)
            print(f"[info] removed temp dir: {tmp_root}", flush=True)


if __name__ == "__main__":
    sys.exit(main())

import test from "node:test";
import assert from "node:assert/strict";
import { SwalChainClient, computeBatchHashHex, MemoryQueueStore } from "../src/index.ts";
import { LocalStorageQueueStore } from "../src/queueStores.ts";

/**
 * One store shared by two SDK instances, with controllable load delays and
 * gates on the commit points. `retireBodies`/`appendIfAbsent` model a
 * correct atomic store: once past the optional pre-commit gate there is
 * no await between reading the current array and mutating it, so writes
 * from the other instance cannot interleave inside the operation. The
 * gates park the flush exactly at its commit point (retire gate on the
 * atomic path, final-save gate on the legacy load/filter/save path) so a
 * cross-instance enqueue can be forced into the load->save window.
 */
class SharedGateStore {
  constructor(items = []) {
    this.items = [...items];
    this.loadDelayMs = 0;
    this.retireGate = null;
    this.saveGate = null;
    this.retireParked = false;
    this.saveParked = false;
    this._releaseRetire = null;
    this._releaseSave = null;
  }
  armRetireGate() {
    this.retireGate = new Promise((resolve) => { this._releaseRetire = resolve; });
  }
  armSaveGate() {
    this.saveGate = new Promise((resolve) => { this._releaseSave = resolve; });
  }
  releaseRetire() { this._releaseRetire?.(); }
  releaseSave() { this._releaseSave?.(); }
  async load() {
    if (this.loadDelayMs > 0) await new Promise((r) => setTimeout(r, this.loadDelayMs));
    return [...this.items];
  }
  async save(items) {
    if (this.saveGate) {
      this.saveParked = true;
      const gate = this.saveGate;
      this.saveGate = null;
      await gate;
    }
    this.items = [...items];
  }
  async retireBodies(bodies) {
    if (this.retireGate) {
      this.retireParked = true;
      const gate = this.retireGate;
      this.retireGate = null;
      await gate;
    }
    // Atomic section: no awaits below this point.
    const counts = new Map();
    for (const body of bodies) counts.set(body, (counts.get(body) ?? 0) + 1);
    const next = [];
    for (const entry of this.items) {
      const body = typeof entry === "string" ? entry : JSON.stringify(entry);
      const pending = counts.get(body) ?? 0;
      if (pending > 0) {
        counts.set(body, pending - 1);
        continue;
      }
      next.push(entry);
    }
    this.items = next;
  }
  async appendIfAbsent(body) {
    // Atomic: no awaits at all.
    for (const entry of this.items) {
      const existing = typeof entry === "string" ? entry : JSON.stringify(entry);
      if (existing === body) return "duplicate";
    }
    this.items.push(body);
    return "added";
  }
  async clear() {
    this.items = [];
  }
}

async function waitUntil(predicate, label) {
  for (let i = 0; i < 500; i += 1) {
    if (predicate()) return;
    await new Promise((r) => setTimeout(r, 1));
  }
  assert.ok(predicate(), `timed out waiting for: ${label}`);
}

test("computeBatchHashHex produces deterministic 64-char SHA-256 hex", async () => {
  const h1 = await computeBatchHashHex([{ id: 1, total: 100 }]);
  const h2 = await computeBatchHashHex([{ id: 1, total: 100 }]);
  assert.equal(h1.length, 64);
  assert.equal(h1, h2);
  assert.match(h1, /^[0-9a-f]{64}$/);
});

test("submitTx queues offline on network failure and flushes idempotently", async () => {
  let online = false;
  const mockFetch = async () => {
    if (!online) throw new Error("network down");
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  };

  const client = new SwalChainClient({
    rpcUrl: "http://127.0.0.1:8545",
    fetchFn: mockFetch,
    queueStore: new MemoryQueueStore(),
  });

  const res1 = await client.submitTx({ dummy: 1 });
  assert.equal(res1.status, "queued");
  assert.equal(await client.pendingOfflineCount(), 1);

  online = true;
  const flushed = await client.flushOfflineQueue();
  assert.deepEqual(flushed, { flushed: 1, remaining: 0 });
  assert.equal(await client.pendingOfflineCount(), 0);
});

test("submitTx treats 409 DuplicateAttestation as idempotent success", async () => {
  const mockFetch = async () =>
    new Response(JSON.stringify({ error: "duplicate" }), {
      status: 409,
      headers: { "content-type": "application/json" },
    });

  const client = new SwalChainClient({
    rpcUrl: "http://127.0.0.1:8545",
    fetchFn: mockFetch,
  });

  const res = await client.submitTx({ dummy: 2 });
  assert.equal(res.status, "duplicate");
  assert.equal(res.httpStatus, 409);
});

test("submitTx preserves the tx in the offline queue on 429 (never rejects/drops it)", async () => {
  let rateLimited = true;
  let fetchCalls = 0;
  const client = new SwalChainClient({
    rpcUrl: "http://127.0.0.1:8545",
    fetchFn: async () => {
      fetchCalls += 1;
      if (rateLimited) {
        return new Response(JSON.stringify({ error: "too many requests: tx admission limit exceeded" }), {
          status: 429,
          headers: { "content-type": "application/json", "retry-after": "60" },
        });
      }
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    },
    queueStore: new MemoryQueueStore(),
  });

  const res = await client.submitTx({ dummy: "rate-limited" });
  assert.equal(res.status, "queued");
  assert.equal(res.httpStatus, 429);
  assert.equal(res.retryAfterMs, 60_000);
  assert.equal(await client.pendingOfflineCount(), 1);

  // Re-submitting the identical signed tx must not duplicate the queued entry.
  await client.submitTx({ dummy: "rate-limited" });
  assert.equal(await client.pendingOfflineCount(), 1);

  // A non-forced flush must honour the remembered Retry-After gate and must
  // not hammer the rate-limited node.
  const callsBeforeGate = fetchCalls;
  const gated = await client.flushOfflineQueue();
  assert.equal(gated.flushed, 0);
  assert.equal(gated.remaining, 1);
  assert.ok(gated.retryAfterMs > 0 && gated.retryAfterMs <= 60_000);
  assert.equal(fetchCalls, callsBeforeGate);

  rateLimited = false;
  assert.deepEqual(await client.flushOfflineQueue({ force: true }), { flushed: 1, remaining: 0 });
  assert.equal(await client.pendingOfflineCount(), 0);
  assert.ok(fetchCalls >= 3);
});

test("flushOfflineQueue stops at the first 429 and preserves the remaining queue in order", async () => {
  let mode = "first-ok-then-429";
  let fetchCalls = 0;
  const queueStore = new MemoryQueueStore();
  await queueStore.save([{ dummy: "a" }, { dummy: "b" }, { dummy: "c" }]);
  const client = new SwalChainClient({
    rpcUrl: "http://127.0.0.1:8545",
    queueStore,
    fetchFn: async () => {
      fetchCalls += 1;
      if (mode === "online") {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      return fetchCalls === 1
        ? new Response(JSON.stringify({ ok: true }), { status: 200 })
        : new Response(JSON.stringify({ error: "too many requests" }), { status: 429 });
    },
  });

  const stopped = await client.flushOfflineQueue();
  assert.deepEqual(stopped, { flushed: 1, remaining: 2 });
  // The third tx must not be attempted against a rate-limiting node.
  assert.equal(fetchCalls, 2);
  // Remaining entries are stored as immutable canonical strings.
  assert.deepEqual(await queueStore.load(), ['{"dummy":"b"}', '{"dummy":"c"}']);

  mode = "online";
  assert.deepEqual(await client.flushOfflineQueue(), { flushed: 2, remaining: 0 });
  assert.deepEqual(await queueStore.load(), []);
});

test("getBlock reads the latest height and returns null for missing blocks", async () => {
  const requests = [];
  const client = new SwalChainClient({
    rpcUrl: "https://chain.example",
    fetchFn: async (url) => {
      requests.push(url);
      return url.endsWith("/latest")
        ? Response.json({ height: 0 })
        : new Response(null, { status: 404 });
    },
  });

  assert.equal((await client.getBlock()).height, 0);
  assert.equal(await client.getBlock(123), null);
  await assert.rejects(client.getBlock(-1), RangeError);
  assert.deepEqual(requests, [
    "https://chain.example/v1/blocks/latest",
    "https://chain.example/v1/blocks/123",
  ]);
});

test("marketplace and AMM reads preserve amounts above the JS safe integer range", async () => {
  const amount = 9007199254740993n;
  const client = new SwalChainClient({
    rpcUrl: "https://chain.example",
    fetchFn: async (url) => {
      const request = new URL(url);
      if (request.pathname.endsWith("/quote")) {
        assert.equal(request.searchParams.get("amount_in"), amount.toString());
        return Response.json({ amount_out: amount.toString() });
      }
      assert.equal(request.searchParams.get("after"), "a".repeat(64));
      assert.equal(request.searchParams.get("limit"), "10");
      return Response.json({ listings: [{ price_swal: amount.toString() }], next_cursor: null });
    },
  });
  const page = await client.listMarketplaceListings("a".repeat(64), 10);
  assert.equal(BigInt(page.listings[0].price_swal), amount);
  const quote = await client.quoteAmmSwap("SwalToUsdc", amount);
  assert.equal(BigInt(quote.amount_out), amount);
});

test("Web Crypto signs the attestation fixture accepted by the Rust RPC", async () => {
  const { signAttestation } = await import("../src/index.ts");
  const { readFile } = await import("node:fs/promises");
  const fixture = JSON.parse(await readFile(new URL("./attest-event.json", import.meta.url), "utf8"));
  const testKey = await crypto.subtle.importKey(
    "pkcs8",
    Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, 20)]),
    "Ed25519",
    false,
    ["sign"],
  );
  const args = [202603n, fixture.sender, fixture.nonce, fixture.payload.AttestEvent, testKey];
  assert.deepEqual(await signAttestation(...args), fixture);
  await assert.rejects(signAttestation(
    args[0], args[1], Number.MAX_SAFE_INTEGER + 1, args[3], testKey,
  ), RangeError);
  // Unknown app strings and non-bigint chain ids are rejected before signing.
  await assert.rejects(signAttestation(
    args[0], args[1], args[2], { ...args[3], app: "Bogus" }, testKey,
  ), TypeError);
  await assert.rejects(signAttestation(
    202603, args[1], args[2], args[3], testKey,
  ), TypeError);
  // Extra input fields are stripped, never propagated into the wire object.
  assert.deepEqual(
    await signAttestation(args[0], args[1], args[2], { ...args[3], unexpected: "leak" }, testKey),
    fixture,
  );
});

test("idempotent reads retry transient 503s with bounded attempts", async () => {
  let calls = 0;
  const client = new SwalChainClient({
    rpcUrl: "https://chain.example",
    readBaseDelayMs: 1,
    readMaxDelayMs: 2,
    readRetryBudgetMs: 1000,
    fetchFn: async () => {
      calls += 1;
      if (calls < 3) return new Response(JSON.stringify({ error: "unavailable" }), { status: 503 });
      return Response.json({ height: 7 });
    },
  });
  assert.equal((await client.getBlock(7)).height, 7);
  assert.equal(calls, 3);
});

test("reads do not retry early when Retry-After outlives the retry budget", async () => {
  let calls = 0;
  const client = new SwalChainClient({
    rpcUrl: "https://chain.example",
    readBaseDelayMs: 1,
    readMaxDelayMs: 2,
    readRetryBudgetMs: 50,
    fetchFn: async () => {
      calls += 1;
      return new Response(JSON.stringify({ error: "limited" }), {
        status: 429,
        headers: { "retry-after": "60" },
      });
    },
  });
  await assert.rejects(client.getBlock(1), /429/);
  assert.equal(calls, 1);
});

test("every operation is bounded by requestTimeoutMs even if fetch ignores abort", async () => {
  const client = new SwalChainClient({
    rpcUrl: "https://chain.example",
    requestTimeoutMs: 10,
    maxReadAttempts: 1,
    fetchFn: () => new Promise(() => {}),
  });
  await assert.rejects(client.healthz(), /timed out/);
});

test("path ids, limits and swap inputs are validated before any fetch", async () => {
  let calls = 0;
  const client = new SwalChainClient({
    rpcUrl: "https://chain.example",
    fetchFn: async () => {
      calls += 1;
      return Response.json({});
    },
  });
  await assert.rejects(client.getAccount("../v1/state/summary"), TypeError);
  await assert.rejects(client.getAttestation("zz"), TypeError);
  await assert.rejects(client.listMarketplaceListings(undefined, 0), RangeError);
  await assert.rejects(client.listMarketplaceListings("nope"), TypeError);
  await assert.rejects(client.quoteAmmSwap("SwalToUsdc", -1n), RangeError);
  await assert.rejects(client.quoteAmmSwap("Bogus", 1n), TypeError);
  assert.equal(calls, 0);
});

test("local offline queue is bounded for distinct txs (backpressure, not silent growth)", async () => {
  const queueStore = new MemoryQueueStore();
  const client = new SwalChainClient({
    rpcUrl: "http://127.0.0.1:8545",
    maxOfflineQueueSize: 1,
    queueStore,
    fetchFn: async () => {
      throw new Error("network down");
    },
  });
  assert.equal((await client.submitTx({ dummy: "one" })).status, "queued");
  await assert.rejects(client.submitTx({ dummy: "two" }), /offline queue full/);
  assert.equal(await client.pendingOfflineCount(), 1);
});

test("flush stops at the first transient 503 and preserves order without more attempts", async () => {
  const queueStore = new MemoryQueueStore();
  await queueStore.save([{ dummy: "a" }, { dummy: "b" }]);
  let calls = 0;
  const client = new SwalChainClient({
    rpcUrl: "http://127.0.0.1:8545",
    queueStore,
    fetchFn: async () => {
      calls += 1;
      return new Response(JSON.stringify({ error: "unavailable" }), { status: 503 });
    },
  });
  assert.deepEqual(await client.flushOfflineQueue(), { flushed: 0, remaining: 2 });
  assert.equal(calls, 1);
  assert.deepEqual(await queueStore.load(), ['{"dummy":"a"}', '{"dummy":"b"}']);
});

test("flush does not lose a tx enqueued while its POST is in flight (deferred fetch)", async () => {
  const queueStore = new MemoryQueueStore();
  await queueStore.save([{ dummy: "a" }]);
  let releaseA;
  let aStarted = false;
  const client = new SwalChainClient({
    rpcUrl: "http://127.0.0.1:8545",
    queueStore,
    fetchFn: async (_url, init) => {
      if (String(init.body).includes('"a"')) {
        aStarted = true;
        return new Promise((resolve) => {
          releaseA = () => resolve(new Response(JSON.stringify({ ok: true }), { status: 200 }));
        });
      }
      throw new Error("network down");
    },
  });
  const flushP = client.flushOfflineQueue();
  for (let i = 0; i < 200 && !aStarted; i += 1) {
    await new Promise((r) => setTimeout(r, 1));
  }
  assert.equal(aStarted, true);
  const submitP = client.submitTx({ dummy: "b" });
  // Let B's own attempt fail and reach the (serialised) enqueue while A flies.
  await new Promise((r) => setTimeout(r, 10));
  releaseA();
  const [flushRes, submitRes] = await Promise.all([flushP, submitP]);
  assert.equal(submitRes.status, "queued");
  assert.deepEqual(flushRes, { flushed: 1, remaining: 0 });
  assert.equal(await client.pendingOfflineCount(), 1);
  assert.deepEqual(await queueStore.load(), ['{"dummy":"b"}']);
});

test("queue mutex: enqueue cannot interleave a flush's final save (gated store)", async () => {
  // Store whose next save() blocks until released. Without the queue mutex,
  // submitTx B enqueues ([A,B]) while the flush is parked in its final
  // save([]), and the flush then blindly overwrites B away.
  let gateSaveStarted;
  let releaseSave;
  const saveStarted = new Promise((resolve) => { gateSaveStarted = resolve; });
  class GatedStore {
    constructor() { this.items = [{ dummy: "a" }]; this.armed = false; }
    arm() { this.armed = true; }
    release() { releaseSave?.(); }
    async load() { return [...this.items]; }
    async save(items) {
      if (this.armed) {
        this.armed = false;
        gateSaveStarted();
        await new Promise((resolve) => { releaseSave = resolve; });
      }
      this.items = [...items];
    }
  }
  const store = new GatedStore();
  const client = new SwalChainClient({
    rpcUrl: "http://127.0.0.1:8545",
    queueStore: store,
    fetchFn: async (_url, init) => {
      if (String(init.body).includes('"a"')) {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      throw new Error("network down");
    },
  });
  store.arm();
  const flushP = client.flushOfflineQueue();
  await saveStarted; // flush is parked inside its final save
  const submitP = client.submitTx({ dummy: "b" });
  await new Promise((r) => setTimeout(r, 20)); // B attempts + tries to enqueue
  store.release();
  const [flushRes, submitRes] = await Promise.all([flushP, submitP]);
  assert.equal(submitRes.status, "queued");
  assert.deepEqual(flushRes, { flushed: 1, remaining: 0 });
  assert.equal(await client.pendingOfflineCount(), 1);
  assert.deepEqual(await store.load(), ['{"dummy":"b"}']);
});

test("two concurrent flushes never re-send the same entry", async () => {
  const queueStore = new MemoryQueueStore();
  await queueStore.save([{ dummy: "a" }, { dummy: "b" }]);
  const sent = [];
  const client = new SwalChainClient({
    rpcUrl: "http://127.0.0.1:8545",
    queueStore,
    fetchFn: async (_url, init) => {
      sent.push(String(init.body));
      await new Promise((r) => setTimeout(r, 5));
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
  });
  const [f1, f2] = await Promise.all([client.flushOfflineQueue(), client.flushOfflineQueue()]);
  assert.deepEqual(sent.sort(), ['{"dummy":"a"}', '{"dummy":"b"}']);
  assert.equal(f1.flushed + f2.flushed, 2);
  assert.equal(await client.pendingOfflineCount(), 0);
});

test("queued payload is the immutable canonical string (caller mutation cannot change bytes)", async () => {
  let online = false;
  const sent = [];
  const client = new SwalChainClient({
    rpcUrl: "http://127.0.0.1:8545",
    queueStore: new MemoryQueueStore(),
    fetchFn: async (_url, init) => {
      if (!online) throw new Error("network down");
      sent.push(String(init.body));
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
  });
  const tx = { sender: "s", nonce: 3, payload: { amount: 100 } };
  assert.equal((await client.submitTx(tx)).status, "queued");
  tx.payload.amount = 999;
  tx.nonce = 99;
  online = true;
  assert.deepEqual(await client.flushOfflineQueue(), { flushed: 1, remaining: 0 });
  assert.deepEqual(sent, ['{"nonce":3,"payload":{"amount":100},"sender":"s"}']);
});

test("offline dedup identity is canonical (key order does not matter)", async () => {
  const client = new SwalChainClient({
    rpcUrl: "http://127.0.0.1:8545",
    queueStore: new MemoryQueueStore(),
    fetchFn: async () => { throw new Error("network down"); },
  });
  await client.submitTx({ b: 2, a: 1 });
  await client.submitTx({ a: 1, b: 2 });
  assert.equal(await client.pendingOfflineCount(), 1);
});

test("submitTx uses redirect:manual and queues on 3xx instead of following it", async () => {
  let calls = 0;
  let seenInit;
  const queueStore = new MemoryQueueStore();
  const client = new SwalChainClient({
    rpcUrl: "http://127.0.0.1:8545",
    queueStore,
    fetchFn: async (_url, init) => {
      calls += 1;
      seenInit = init;
      return new Response(JSON.stringify({ redirect: true }), {
        status: 307,
        headers: { location: "https://elsewhere.example/v1/tx" },
      });
    },
  });
  const res = await client.submitTx({ dummy: "r" });
  assert.equal(res.status, "queued");
  assert.equal(res.httpStatus, 307);
  assert.equal(calls, 1);
  assert.equal(seenInit.redirect, "manual");
  assert.equal(await client.pendingOfflineCount(), 1);
});

test("attempt deadline covers a hung response body, and GET budget caps an attempt", async () => {
  const hungBody = new SwalChainClient({
    rpcUrl: "https://chain.example",
    requestTimeoutMs: 30,
    maxReadAttempts: 1,
    fetchFn: async () => new Response(new ReadableStream({ pull() {} }), { status: 200 }),
  });
  await assert.rejects(hungBody.healthz(), /timed out/);

  let calls = 0;
  const started = Date.now();
  const budgeted = new SwalChainClient({
    rpcUrl: "https://chain.example",
    requestTimeoutMs: 5000,
    readRetryBudgetMs: 40,
    maxReadAttempts: 3,
    fetchFn: () => { calls += 1; return new Promise(() => {}); },
  });
  await assert.rejects(budgeted.healthz(), /timed out/);
  assert.ok(Date.now() - started < 1500, "GET total budget must cap the attempt timeout");
  assert.equal(calls, 1);
});

test("502/504 are transient in submitTx too (queued, never definite rejections)", async () => {
  for (const status of [502, 504]) {
    const queueStore = new MemoryQueueStore();
    const client = new SwalChainClient({
      rpcUrl: "http://127.0.0.1:8545",
      queueStore,
      fetchFn: async () => new Response(JSON.stringify({ error: "bad gateway" }), { status }),
    });
    const res = await client.submitTx({ dummy: `s${status}` });
    assert.equal(res.status, "queued");
    assert.equal(res.httpStatus, status);
    assert.equal(await client.pendingOfflineCount(), 1);
  }
});

test("flush retires an entry whose nonce the node already consumed (lost confirmation)", async () => {
  const queueStore = new MemoryQueueStore();
  await queueStore.save([{ dummy: "applied" }]);
  const client = new SwalChainClient({
    rpcUrl: "http://127.0.0.1:8545",
    queueStore,
    fetchFn: async () => new Response(
      JSON.stringify({ error: "invalid nonce: expected 5, got 3" }),
      { status: 400 },
    ),
  });
  assert.deepEqual(await client.flushOfflineQueue(), { flushed: 1, remaining: 0 });
  assert.equal(await client.pendingOfflineCount(), 0);

  // A FUTURE nonce (got > expected) was not applied: retained, not retired.
  const futureStore = new MemoryQueueStore();
  await futureStore.save([{ dummy: "future" }]);
  const futureClient = new SwalChainClient({
    rpcUrl: "http://127.0.0.1:8545",
    queueStore: futureStore,
    fetchFn: async () => new Response(
      JSON.stringify({ error: "invalid nonce: expected 3, got 5" }),
      { status: 400 },
    ),
  });
  assert.deepEqual(await futureClient.flushOfflineQueue(), { flushed: 0, remaining: 1 });
});

test("fetch errors are wrapped generically (no original message or URL leaks)", async () => {
  const client = new SwalChainClient({
    rpcUrl: "https://chain.example",
    maxReadAttempts: 1,
    fetchFn: async () => {
      throw new Error("fetch failed https://internal.example/secret-token-value");
    },
  });
  await assert.rejects(client.healthz(), (err) => {
    assert.equal(err.message, "request failed");
    assert.ok(!String(err.message).includes("secret"));
    return true;
  });
});

test("submitTx and quote inputs reject bigint/non-finite/out-of-range before any fetch", async () => {
  let calls = 0;
  const client = new SwalChainClient({
    rpcUrl: "https://chain.example",
    fetchFn: async () => { calls += 1; return Response.json({}); },
  });
  await assert.rejects(client.submitTx({ amount: 10n }), TypeError);
  await assert.rejects(client.submitTx({ amount: Number.NaN }), TypeError);
  await assert.rejects(client.submitTx({ amount: Number.POSITIVE_INFINITY }), TypeError);
  const circular = {};
  circular.self = circular;
  await assert.rejects(client.submitTx(circular), TypeError);
  await assert.rejects(client.quoteAmmSwap("SwalToUsdc", 1n << 128n), RangeError);
  assert.equal(calls, 0);
});

test("signer rejects bigint timestamps, bad counts and non-string hashes before signing", async () => {
  const { signAttestation } = await import("../src/index.ts");
  const { readFile } = await import("node:fs/promises");
  const fixture = JSON.parse(await readFile(new URL("./attest-event.json", import.meta.url), "utf8"));
  const testKey = await crypto.subtle.importKey(
    "pkcs8",
    Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, 20)]),
    "Ed25519",
    false,
    ["sign"],
  );
  const payload = fixture.payload.AttestEvent;
  await assert.rejects(
    signAttestation(202603n, fixture.sender, fixture.nonce, { ...payload, event_timestamp: 1n }, testKey),
    TypeError,
  );
  await assert.rejects(
    signAttestation(202603n, fixture.sender, fixture.nonce, { ...payload, event_timestamp: -5 }, testKey),
    RangeError,
  );
  await assert.rejects(
    signAttestation(202603n, fixture.sender, fixture.nonce, { ...payload, event_timestamp: Number.NaN }, testKey),
    RangeError,
  );
  await assert.rejects(
    signAttestation(202603n, fixture.sender, fixture.nonce, { ...payload, record_count: -1 }, testKey),
    RangeError,
  );
  await assert.rejects(
    signAttestation(202603n, fixture.sender, fixture.nonce, { ...payload, record_count: 1n }, testKey),
    TypeError,
  );
  await assert.rejects(
    signAttestation(202603n, fixture.sender, fixture.nonce, { ...payload, batch_hash: 42 }, testKey),
    TypeError,
  );
  await assert.rejects(
    signAttestation(202603n, fixture.sender, 1n, payload, testKey),
    RangeError,
  );
});

test("cross-instance: flush retire preserves a tx B enqueues at the flush commit point (deferred fetch)", async () => {
  const store = new SharedGateStore(['{"dummy":"a"}']);
  store.armRetireGate();
  store.armSaveGate();
  let releaseFetch;
  let fetchStarted = false;
  const fetchGate = new Promise((resolve) => { releaseFetch = resolve; });
  const clientA = new SwalChainClient({
    rpcUrl: "http://127.0.0.1:8545",
    queueStore: store,
    fetchFn: async (_url, init) => {
      if (String(init.body).includes('"a"')) {
        fetchStarted = true;
        await fetchGate;
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      throw new Error("network down");
    },
  });
  const clientB = new SwalChainClient({
    rpcUrl: "http://127.0.0.1:8545",
    queueStore: store,
    fetchFn: async () => { throw new Error("network down"); },
  });

  const flushP = clientA.flushOfflineQueue();
  await waitUntil(() => fetchStarted, "A flush fetch");
  releaseFetch();
  // A reaches its commit point: parked in the retire gate (atomic path)
  // or in the final save gate (legacy load/filter/save path). Either way
  // it has not yet committed its removal when B enqueues below. This is
  // the load->save window: reverting the flush tail to load/filter/save
  // makes B's entry land in that window and then get overwritten.
  await waitUntil(() => store.retireParked || store.saveParked, "A flush commit point");
  const submitRes = await clientB.submitTx({ dummy: "b" });
  assert.equal(submitRes.status, "queued");
  store.releaseRetire();
  store.releaseSave();
  const flushRes = await flushP;
  assert.deepEqual(flushRes, { flushed: 1, remaining: 1 });
  assert.deepEqual(await store.load(), ['{"dummy":"b"}']);
});

test("cross-instance: concurrent enqueues of distinct txs from two instances both survive", async () => {
  const store = new SharedGateStore([]);
  store.loadDelayMs = 10;
  const makeClient = () => new SwalChainClient({
    rpcUrl: "http://127.0.0.1:8545",
    queueStore: store,
    fetchFn: async () => { throw new Error("network down"); },
  });
  const [r1, r2] = await Promise.all([
    makeClient().submitTx({ dummy: "x" }),
    makeClient().submitTx({ dummy: "y" }),
  ]);
  assert.equal(r1.status, "queued");
  assert.equal(r2.status, "queued");
  assert.deepEqual([...(await store.load())].sort(), ['{"dummy":"x"}', '{"dummy":"y"}']);
});

test("cross-instance: concurrent duplicate enqueues from two instances leave a single entry", async () => {
  const store = new SharedGateStore([]);
  store.loadDelayMs = 10;
  const makeClient = () => new SwalChainClient({
    rpcUrl: "http://127.0.0.1:8545",
    queueStore: store,
    fetchFn: async () => { throw new Error("network down"); },
  });
  const [r1, r2] = await Promise.all([
    makeClient().submitTx({ dummy: "same" }),
    makeClient().submitTx({ dummy: "same" }),
  ]);
  assert.equal(r1.status, "queued");
  assert.equal(r2.status, "queued");
  assert.deepEqual(await store.load(), ['{"dummy":"same"}']);
});

test("submitTx maps already-applied InvalidNonce (got < expected) to duplicate; future nonce still rejects", async () => {
  const appliedStore = new MemoryQueueStore();
  const applied = new SwalChainClient({
    rpcUrl: "http://127.0.0.1:8545",
    queueStore: appliedStore,
    fetchFn: async () => new Response(
      JSON.stringify({ error: "invalid nonce: expected 5, got 3" }),
      { status: 400, headers: { "content-type": "application/json" } },
    ),
  });
  const res = await applied.submitTx({ dummy: "applied" });
  assert.equal(res.status, "duplicate");
  assert.equal(res.httpStatus, 400);
  assert.equal(await applied.pendingOfflineCount(), 0);

  const futureStore = new MemoryQueueStore();
  const future = new SwalChainClient({
    rpcUrl: "http://127.0.0.1:8545",
    queueStore: futureStore,
    fetchFn: async () => new Response(
      JSON.stringify({ error: "invalid nonce: expected 3, got 5" }),
      { status: 400, headers: { "content-type": "application/json" } },
    ),
  });
  await assert.rejects(future.submitTx({ dummy: "future" }), /submitTx rejected \(400\)/);
  assert.equal(await future.pendingOfflineCount(), 0);
});

test("LocalStorageQueueStore retireBodies/appendIfAbsent operate on the current stored array", async () => {
  const dump = new Map();
  const storage = {
    getItem: (k) => dump.get(k) ?? null,
    setItem: (k, v) => dump.set(k, v),
    removeItem: (k) => dump.delete(k),
  };
  const store = new LocalStorageQueueStore("swal:test:queue", storage);
  await store.save([{ dummy: "a" }, { dummy: "b" }]);
  await store.retireBodies(['{"dummy":"a"}']);
  assert.deepEqual(await store.load(), [{ dummy: "b" }]);
  assert.equal(await store.appendIfAbsent('{"dummy":"b"}'), "duplicate");
  assert.equal(await store.appendIfAbsent('{"dummy":"c"}'), "added");
  assert.deepEqual(await store.load(), [{ dummy: "b" }, '{"dummy":"c"}']);
  // Exactly one occurrence per body is retired.
  await store.save(['{"dummy":"c"}', '{"dummy":"c"}']);
  await store.retireBodies(['{"dummy":"c"}']);
  assert.deepEqual(await store.load(), ['{"dummy":"c"}']);
});

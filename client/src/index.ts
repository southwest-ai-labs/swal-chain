export type AppSource = "Fize" | "Shelf" | "GaraG" | { Custom: string };

export interface SubmitTxResult {
  status: "committed" | "queued" | "duplicate";
  httpStatus: number;
  body: unknown;
  /** Parsed `Retry-After` hint (ms) when the node sent one on 429/503. */
  retryAfterMs?: number;
}

export interface FlushOfflineQueueResult {
  flushed: number;
  remaining: number;
  /** Ms until a previously received `Retry-After` gate expires; set only when waiting. */
  retryAfterMs?: number;
}

export interface FlushOfflineQueueOptions {
  /** Bypass a remembered `Retry-After` gate. Explicit manual override only. */
  force?: boolean;
}

export interface BlockSummary {
  height: number;
  hash: string;
  prev_hash: string;
  state_root: string;
  tx_merkle_root: string;
  timestamp: number;
  proposer: string;
  tx_count: number;
}

export interface MarketplaceListing {
  dataset_id: string;
  creator: string;
  content_hash: string;
  price_swal: string;
  resource_kind: string;
  listed_at_height: number;
}

export interface MarketplacePage {
  listings: MarketplaceListing[];
  next_cursor: string | null;
}

export type SwapDirection = "SwalToUsdc" | "UsdcToSwal";

export interface AmmQuote {
  direction: SwapDirection;
  amount_in: string;
  amount_out: string;
  fee_lp: string;
  fee_burn_swal: string;
  price_impact_bps: number;
  height: number;
}

export interface OfflineQueueStore {
  load(): Promise<unknown[]>;
  save(items: unknown[]): Promise<void>;
  /**
   * Atomically removes exactly one occurrence of each canonical body from
   * the store's CURRENT array (one IndexedDB readwrite transaction, one
   * synchronous localStorage read-modify-write, or one synchronous
   * in-memory mutation in the built-in stores). Only stores implementing
   * this (and `appendIfAbsent`) preserve enqueues made by OTHER
   * instances/tabs sharing the store during a flush; without them the SDK
   * falls back to load/filter/save under its per-instance lock only.
   */
  retireBodies?(bodies: string[]): Promise<void>;
  /**
   * Atomically appends `body` only when its canonical identity is absent
   * from the store's current array. See `retireBodies` for the
   * cross-instance guarantee and the no-op fallback.
   */
  appendIfAbsent?(body: string): Promise<"added" | "duplicate">;
}

export class MemoryQueueStore implements OfflineQueueStore {
  private items: unknown[] = [];
  async load(): Promise<unknown[]> {
    return [...this.items];
  }
  async save(items: unknown[]): Promise<void> {
    this.items = [...items];
  }
  // No awaits between read and mutation: runs in one JS turn, so instances
  // sharing this store cannot interleave an enqueue inside the retire.
  // Remaining entries are canonicalised, preserving the representation a
  // flush previously produced via load/filter/save.
  async retireBodies(bodies: string[]): Promise<void> {
    const counts = new Map<string, number>();
    for (const body of bodies) counts.set(body, (counts.get(body) ?? 0) + 1);
    const next: unknown[] = [];
    for (const entry of this.items) {
      const body = queueEntryBody(entry);
      if (body !== null) {
        const pending = counts.get(body) ?? 0;
        if (pending > 0) {
          counts.set(body, pending - 1);
          continue;
        }
        next.push(body);
      } else {
        next.push(entry);
      }
    }
    this.items = next;
  }
  async appendIfAbsent(body: string): Promise<"added" | "duplicate"> {
    for (const entry of this.items) {
      if (queueEntryBody(entry) === body) return "duplicate";
    }
    this.items.push(body);
    return "added";
  }
}

export interface SwalChainClientOptions {
  /** Base URL of swal-node RPC, e.g. http://127.0.0.1:8545 or https://chain.swal.network */
  rpcUrl: string;
  /** Optional custom fetch implementation (defaults to globalThis.fetch) */
  fetchFn?: typeof fetch;
  /** Optional persistent offline queue store (e.g. IndexedDB/localStorage wrapper in PWAs) */
  queueStore?: OfflineQueueStore;
  /** Per-attempt timeout for every HTTP operation (default 10000 ms). */
  requestTimeoutMs?: number;
  /** Total attempts for idempotent GET reads only (default 3, max 5). POST /v1/tx is never auto-retried. */
  maxReadAttempts?: number;
  /** Base delay for jittered exponential backoff between read retries (default 200 ms). */
  readBaseDelayMs?: number;
  /** Cap for a single backoff delay between read retries (default 5000 ms). */
  readMaxDelayMs?: number;
  /** Total budget for read retries, including sleeps (default 15000 ms). */
  readRetryBudgetMs?: number;
  /** Cap on distinct txs held in the local offline queue (default 1024). */
  maxOfflineQueueSize?: number;
  /** Injectable clock (ms epoch) for deterministic tests. */
  nowMs?: () => number;
}

const DEFAULT_REQUEST_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_READ_ATTEMPTS = 3;
const DEFAULT_READ_BASE_DELAY_MS = 200;
const DEFAULT_READ_MAX_DELAY_MS = 5_000;
const DEFAULT_READ_RETRY_BUDGET_MS = 15_000;
const DEFAULT_MAX_OFFLINE_QUEUE_SIZE = 1024;
const MAX_RETRY_AFTER_MS = 24 * 60 * 60 * 1000;

function assertHex64(value: unknown, label: string): string {
  if (typeof value !== "string" || !/^[0-9a-f]{64}$/.test(value)) {
    throw new TypeError(`${label} must be 64 lowercase hex characters`);
  }
  return value;
}

function positiveFiniteOption(value: number | undefined, fallback: number, label: string): number {
  const resolved = value ?? fallback;
  if (typeof resolved !== "number" || !Number.isFinite(resolved) || resolved <= 0) {
    throw new RangeError(`${label} must be a positive finite number`);
  }
  return resolved;
}

function parseRetryAfterMs(headerValue: string | null, nowMs: number): number | undefined {
  if (headerValue === null) return undefined;
  const trimmed = headerValue.trim();
  if (/^\d+$/.test(trimmed)) {
    const secs = Number(trimmed);
    if (Number.isSafeInteger(secs)) return Math.min(secs * 1000, MAX_RETRY_AFTER_MS);
    return undefined;
  }
  const dateMs = Date.parse(trimmed);
  if (Number.isFinite(dateMs)) {
    return Math.min(Math.max(dateMs - nowMs, 0), MAX_RETRY_AFTER_MS);
  }
  return undefined;
}

function sleepMs(ms: number): Promise<void> {
  return ms <= 0 ? Promise.resolve() : new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Canonical JSON encoding used for every signed-tx byte string this client
 * sends or queues. One encoding, computed once at submit time: the exact
 * string that goes on the wire is the exact string stored in the offline
 * queue, so a caller mutating its object afterwards cannot change the bytes
 * a later flush re-sends. Key order is normalised (sorted recursively) so
 * de-duplication identity does not depend on insertion order. Non-JSON
 * values (bigint, undefined, functions, symbols, NaN/Infinity, circular
 * references, class instances) are rejected before any fetch: an amount or
 * timestamp smuggled in as bigint must fail here, not inside JSON.stringify
 * after signing.
 */
function canonicalStringify(value: unknown): string {
  const seen = new Set<object>();
  const walk = (v: unknown): string => {
    if (v === null) return "null";
    switch (typeof v) {
      case "string":
        return JSON.stringify(v);
      case "number":
        if (!Number.isFinite(v)) {
          throw new TypeError("non-finite numbers are not valid JSON amounts/timestamps");
        }
        return JSON.stringify(v);
      case "boolean":
        return v ? "true" : "false";
      case "object": {
        if (seen.has(v)) throw new TypeError("circular structures are not JSON-serializable");
        seen.add(v);
        try {
          if (Array.isArray(v)) return `[${v.map(walk).join(",")}]`;
          const proto = Object.getPrototypeOf(v) as unknown;
          if (proto !== Object.prototype && proto !== null) {
            throw new TypeError("only plain JSON objects are serializable");
          }
          const record = v as Record<string, unknown>;
          const keys = Object.keys(record).sort();
          return `{${keys.map((k) => `${JSON.stringify(k)}:${walk(record[k])}`).join(",")}}`;
        } finally {
          seen.delete(v);
        }
      }
      default:
        throw new TypeError(`value of type ${typeof v} is not JSON-serializable`);
    }
  };
  return walk(value);
}

/** Canonical queue identity for a stored entry, or null if it cannot be encoded. */
function queueEntryBody(entry: unknown): string | null {
  if (typeof entry === "string") {
    try {
      return canonicalStringify(JSON.parse(entry) as unknown);
    } catch {
      return entry;
    }
  }
  try {
    return canonicalStringify(entry);
  } catch {
    return null;
  }
}

/**
 * True when a 400 body reports InvalidNonce with `got < expected`: the tx
 * nonce is already consumed, i.e. this exact tx was applied and only its
 * confirmation was lost. A future nonce (`got > expected`) is NOT applied.
 */
function isAlreadyAppliedInvalidNonce(body: unknown): boolean {
  if (body === null || typeof body !== "object") return false;
  const message = (body as { error?: unknown }).error;
  if (typeof message !== "string") return false;
  const match = /invalid nonce: expected (\d+), got (\d+)/i.exec(message);
  if (match === null) return false;
  const expected = Number(match[1]);
  const got = Number(match[2]);
  return Number.isSafeInteger(expected) && Number.isSafeInteger(got) && got < expected;
}

interface RawResponse {
  status: number;
  ok: boolean;
  headers: Headers;
  bodyText: string;
}

function parseBodyOr(raw: RawResponse, fallback: unknown): unknown {
  try {
    return raw.bodyText.length > 0 ? (JSON.parse(raw.bodyText) as unknown) : fallback;
  } catch {
    return fallback;
  }
}

/**
 * Computes a deterministic SHA-256 hex digest (64 chars) over a batch of
 * local business records without sending any PII or raw payload on-chain.
 */
export async function computeBatchHashHex(records: unknown[]): Promise<string> {
  const canonical = canonicalStringify(records);
  const bytes = new TextEncoder().encode(canonical);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export class SwalChainClient {
  private readonly rpcUrl: string;
  private readonly fetchFn: typeof fetch;
  private readonly queueStore: OfflineQueueStore;
  private readonly requestTimeoutMs: number;
  private readonly maxReadAttempts: number;
  private readonly readBaseDelayMs: number;
  private readonly readMaxDelayMs: number;
  private readonly readRetryBudgetMs: number;
  private readonly maxOfflineQueueSize: number;
  private readonly nowMs: () => number;
  private retryAfterUntilMs = 0;
  /**
   * Promise-chain mutex serialising every offline-queue operation
   * (enqueue, flush, count) WITHIN this instance. Without it a flush that
   * loaded [A] and then saved [] after its POST would silently erase a B
   * enqueued meanwhile (read-modify-write race) and two concurrent flushes
   * could re-send the same entries. The chain never rejects: each link
   * folds the previous outcome to void so one failure cannot wedge the
   * queue. This lock is per-instance only: cross-instance safety is NOT
   * provided by the lock — it comes from the store's atomic
   * `retireBodies`/`appendIfAbsent` operations when the store implements
   * them (see `flushOfflineQueue`/`enqueueCanonical`); stores without
   * them keep only this instance-level guarantee via the fallback path.
   */
  private queueChain: Promise<void> = Promise.resolve();

  private withQueueLock<T>(op: () => Promise<T>): Promise<T> {
    const run = this.queueChain.then(op, op);
    this.queueChain = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  constructor(options: SwalChainClientOptions) {
    if (typeof options.rpcUrl !== "string" || options.rpcUrl.trim().length === 0) {
      throw new TypeError("rpcUrl must be a non-empty string");
    }
    this.rpcUrl = options.rpcUrl.replace(/\/+$/, "");
    const defaultFetch = globalThis.fetch?.bind(globalThis);
    const fetchFn = options.fetchFn ?? defaultFetch;
    if (typeof fetchFn !== "function") {
      throw new TypeError("fetchFn must be a function (globalThis.fetch unavailable)");
    }
    this.fetchFn = fetchFn;
    this.queueStore = options.queueStore ?? new MemoryQueueStore();
    this.requestTimeoutMs = positiveFiniteOption(
      options.requestTimeoutMs,
      DEFAULT_REQUEST_TIMEOUT_MS,
      "requestTimeoutMs",
    );
    const maxReadAttempts = options.maxReadAttempts ?? DEFAULT_MAX_READ_ATTEMPTS;
    if (!Number.isSafeInteger(maxReadAttempts) || maxReadAttempts < 1 || maxReadAttempts > 5) {
      throw new RangeError("maxReadAttempts must be an integer between 1 and 5");
    }
    this.maxReadAttempts = maxReadAttempts;
    this.readBaseDelayMs = positiveFiniteOption(
      options.readBaseDelayMs,
      DEFAULT_READ_BASE_DELAY_MS,
      "readBaseDelayMs",
    );
    this.readMaxDelayMs = positiveFiniteOption(
      options.readMaxDelayMs,
      DEFAULT_READ_MAX_DELAY_MS,
      "readMaxDelayMs",
    );
    if (this.readMaxDelayMs < this.readBaseDelayMs) {
      throw new RangeError("readMaxDelayMs must be >= readBaseDelayMs");
    }
    this.readRetryBudgetMs = positiveFiniteOption(
      options.readRetryBudgetMs,
      DEFAULT_READ_RETRY_BUDGET_MS,
      "readRetryBudgetMs",
    );
    const maxOfflineQueueSize = options.maxOfflineQueueSize ?? DEFAULT_MAX_OFFLINE_QUEUE_SIZE;
    if (
      !Number.isSafeInteger(maxOfflineQueueSize) ||
      maxOfflineQueueSize < 1 ||
      maxOfflineQueueSize > 1_000_000
    ) {
      throw new RangeError("maxOfflineQueueSize must be an integer between 1 and 1000000");
    }
    this.maxOfflineQueueSize = maxOfflineQueueSize;
    this.nowMs = options.nowMs ?? (() => Date.now());
  }

  /**
   * One HTTP attempt bounded by `timeoutMs` end-to-end: the deadline covers
   * the fetch AND reading the full response body (`res.text()`), not just
   * response headers — a node that sends headers then stalls the body is
   * still bounded. Transport errors are rethrown as a generic Error with no
   * original message/URL: a fetchFn error frequently embeds the endpoint
   * (and anything in it), and SDK errors must never echo it to callers.
   */
  private async fetchWithTimeout(
    url: string,
    init: RequestInit | undefined,
    timeoutMs: number,
  ): Promise<RawResponse> {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    let timedOut = false;
    const timeoutError = new Error("request timed out");
    timeoutError.name = "TimeoutError";
    const timeoutPromise = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => {
        timedOut = true;
        controller.abort();
        reject(timeoutError);
      }, timeoutMs);
    });
    try {
      const work = (async (): Promise<RawResponse> => {
        const res = await this.fetchFn(url, { ...init, signal: controller.signal });
        const bodyText = await res.text();
        return { status: res.status, ok: res.ok, headers: res.headers, bodyText };
      })();
      return await Promise.race([work, timeoutPromise]);
    } catch (err) {
      if (timedOut || err === timeoutError) throw timeoutError;
      throw new Error("request failed");
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  }

  private parseJsonBody(raw: RawResponse): unknown {
    try {
      return JSON.parse(raw.bodyText) as unknown;
    } catch {
      throw new Error("invalid JSON response");
    }
  }

  private backoffDelayMs(attempt: number): number {
    const capped = Math.min(
      this.readMaxDelayMs,
      this.readBaseDelayMs * 2 ** (attempt - 1),
    );
    return Math.floor(Math.random() * capped);
  }

  /**
   * GET-only retry: bounded attempts, jittered exponential backoff, a total
   * budget, and `Retry-After` respected (if the hint would outlive the budget
   * the last response is returned instead of retrying early). Non-retryable
   * statuses are returned to the caller unchanged.
   */
  private async fetchRead(url: string): Promise<RawResponse> {
    const startedMs = this.nowMs();
    const deadlineMs = startedMs + this.readRetryBudgetMs;
    for (let attempt = 1; ; attempt += 1) {
      let res: RawResponse;
      try {
        // Per-attempt timeout is capped by the remaining total budget, so
        // one slow attempt can never blow the GET budget on its own.
        const remainingMs = deadlineMs - this.nowMs();
        if (remainingMs <= 0) throw new Error("request failed");
        res = await this.fetchWithTimeout(
          url,
          undefined,
          Math.min(this.requestTimeoutMs, remainingMs),
        );
      } catch (err) {
        if (attempt >= this.maxReadAttempts) throw err;
        const delayMs = this.backoffDelayMs(attempt);
        if (this.nowMs() + delayMs > deadlineMs) throw err;
        await sleepMs(delayMs);
        continue;
      }
      const retryableStatus = res.status === 429 || res.status === 502 || res.status === 503 || res.status === 504;
      if (!retryableStatus || attempt >= this.maxReadAttempts) return res;
      const retryAfterMs = parseRetryAfterMs(res.headers.get("retry-after"), this.nowMs());
      const delayMs = retryAfterMs ?? this.backoffDelayMs(attempt);
      if (this.nowMs() + delayMs > deadlineMs) return res;
      await sleepMs(delayMs);
    }
  }

  async healthz(): Promise<unknown> {
    const res = await this.fetchRead(`${this.rpcUrl}/healthz`);
    if (!res.ok) throw new Error(`healthz failed: ${res.status}`);
    return this.parseJsonBody(res);
  }

  async stateSummary(): Promise<unknown> {
    const res = await this.fetchRead(`${this.rpcUrl}/v1/state/summary`);
    if (!res.ok) throw new Error(`state/summary failed: ${res.status}`);
    return this.parseJsonBody(res);
  }

  async getBlock(height: number | "latest" = "latest"): Promise<BlockSummary | null> {
    if (height !== "latest" && (!Number.isSafeInteger(height) || height < 0)) {
      throw new RangeError("Block height must be a nonnegative safe integer");
    }
    const res = await this.fetchRead(`${this.rpcUrl}/v1/blocks/${encodeURIComponent(String(height))}`);
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`blocks/${height} failed: ${res.status}`);
    return this.parseJsonBody(res);
  }

  async getAccount(accountIdHex: string): Promise<unknown> {
    assertHex64(accountIdHex, "accountIdHex");
    const res = await this.fetchRead(`${this.rpcUrl}/v1/accounts/${accountIdHex}`);
    if (!res.ok) throw new Error(`accounts/${accountIdHex} failed: ${res.status}`);
    return this.parseJsonBody(res);
  }

  async getAttestation(batchHashHex: string): Promise<unknown | null> {
    assertHex64(batchHashHex, "batchHashHex");
    const res = await this.fetchRead(`${this.rpcUrl}/v1/attestations/${batchHashHex}`);
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`attestations/${batchHashHex} failed: ${res.status}`);
    return this.parseJsonBody(res);
  }

  async listMarketplaceListings(after?: string, limit = 25): Promise<MarketplacePage> {
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
      throw new RangeError("limit must be an integer between 1 and 100");
    }
    const query = new URLSearchParams({ limit: String(limit) });
    if (after !== undefined) {
      assertHex64(after, "after");
      query.set("after", after);
    }
    const res = await this.fetchRead(`${this.rpcUrl}/v1/marketplace/listings?${query}`);
    if (!res.ok) throw new Error(`marketplace/listings failed: ${res.status}`);
    return this.parseJsonBody(res);
  }

  async quoteAmmSwap(direction: SwapDirection, amountIn: bigint): Promise<AmmQuote> {
    if (direction !== "SwalToUsdc" && direction !== "UsdcToSwal") {
      throw new TypeError("direction must be SwalToUsdc or UsdcToSwal");
    }
    if (typeof amountIn !== "bigint" || amountIn <= 0n) {
      throw new RangeError("amountIn must be a positive bigint");
    }
    // The node parses amount_in as u128; reject out-of-range here instead
    // of round-tripping a guaranteed 400.
    if (amountIn > (1n << 128n) - 1n) {
      throw new RangeError("amountIn exceeds the u128 range");
    }
    const query = new URLSearchParams({ direction, amount_in: amountIn.toString() });
    const res = await this.fetchRead(`${this.rpcUrl}/v1/amm/quote?${query}`);
    if (!res.ok) throw new Error(`amm/quote failed: ${res.status}`);
    return this.parseJsonBody(res);
  }

  async checkMarketplaceAccess(datasetIdHex: string, buyerHex: string): Promise<boolean> {
    assertHex64(datasetIdHex, "datasetIdHex");
    assertHex64(buyerHex, "buyerHex");
    const res = await this.fetchRead(
      `${this.rpcUrl}/v1/marketplace/access/${datasetIdHex}/${buyerHex}`,
    );
    if (res.status === 404) return false;
    if (!res.ok) throw new Error(`marketplace/access failed: ${res.status}`);
    const data = parseBodyOr(res, {}) as { has_access?: unknown };
    // Fail closed: only an explicit JSON `true` grants access.
    return data.has_access === true;
  }

  /**
   * Submits a signed `UnverifiedTx` to `POST /v1/tx` exactly once.
   *
   * A POST is never blindly re-sent in-process: if the response is lost the
   * server may already have committed. Instead the *identical signed* payload
   * is queued locally (bounded, de-duplicated) for a later `flushOfflineQueue()`;
   * re-submitting that same signed tx is safe because chain nonce / duplicate
   * checks make it idempotent. Re-signing or mutating the payload between
   * attempts would break that guarantee and must not be done implicitly.
   * - `200/201` -> committed
   * - `202` -> queued on node's offline queue
   * - `409` -> duplicate attestation (idempotent success)
   * - `400` InvalidNonce with `got < expected` -> `duplicate`: the nonce is
   *   already consumed, so this exact tx was applied and only its
   *   confirmation was lost (same classification as in `flushOfflineQueue`).
   *   `got > expected` (future nonce) is NOT applied and still rejects.
   * - `429` -> node admission rate limit; stored locally, `Retry-After` honoured
   * - Network error / timeout / `502` / `503` / `504` -> stored locally for
   *   later flush. 502/503/504 are transient/uncertain (a proxy or the node
   *   may already have committed), never definite rejections: the identical
   *   canonical bytes are queued, exactly as on a transport failure.
   * - Redirect (`3xx`, forced `redirect: "manual"`): the outcome is
   *   uncertain — a 307/308 would otherwise be auto-followed re-sending the
   *   signed body to another origin — so the tx is queued locally and never
   *   re-sent by following the redirect.
   * The canonical byte string is computed once here (bigint / non-finite /
   * circular payloads throw TypeError before any fetch) and that same
   * immutable string is both sent and queued; later mutation of the
   * caller's object cannot change what a flush re-sends.
   * Throws (without echoing the response body) on definite rejections and
   * when the bounded local queue is full.
   */
  async submitTx(signedTx: unknown): Promise<SubmitTxResult> {
    const canonical = canonicalStringify(signedTx);
    let res: RawResponse;
    try {
      res = await this.fetchWithTimeout(
        `${this.rpcUrl}/v1/tx`,
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: canonical,
          redirect: "manual",
        },
        this.requestTimeoutMs,
      );
    } catch {
      if ((await this.enqueueCanonical(canonical)) === "full") {
        throw new Error("submitTx unavailable and offline queue full");
      }
      return { status: "queued", httpStatus: 0, body: { offline_queued: true } };
    }
    const body = parseBodyOr(res, {});

    if (res.status === 409) {
      return { status: "duplicate", httpStatus: 409, body };
    }
    if (res.status === 202) {
      return { status: "queued", httpStatus: 202, body };
    }
    if ((res.status >= 300 && res.status < 400) || res.status === 0) {
      // Uncertain outcome, do not follow: queue the identical bytes.
      // (Status 0 is how browsers surface an opaqueredirect under
      // redirect:"manual"; Node surfaces the real 3xx status.)
      if ((await this.enqueueCanonical(canonical)) === "full") {
        throw new Error(`submitTx uncertain (${res.status}) and offline queue full`);
      }
      return { status: "queued", httpStatus: res.status, body };
    }
    if (res.status === 429 || res.status === 502 || res.status === 503 || res.status === 504) {
      const retryAfterMs = parseRetryAfterMs(res.headers.get("retry-after"), this.nowMs());
      if ((await this.enqueueCanonical(canonical)) === "full") {
        throw new Error(`submitTx rejected (${res.status}) and offline queue full`);
      }
      if (retryAfterMs !== undefined) {
        this.retryAfterUntilMs = Math.max(this.retryAfterUntilMs, this.nowMs() + retryAfterMs);
      }
      return retryAfterMs === undefined
        ? { status: "queued", httpStatus: res.status, body }
        : { status: "queued", httpStatus: res.status, body, retryAfterMs };
    }
    if (res.status === 400 && isAlreadyAppliedInvalidNonce(body)) {
      // Already applied (got < expected): idempotent success, not a
      // rejection and not queued again. got > expected falls through to
      // the definite rejection below.
      return { status: "duplicate", httpStatus: res.status, body };
    }
    if (!res.ok) {
      throw new Error(`submitTx rejected (${res.status})`);
    }
    return { status: "committed", httpStatus: res.status, body };
  }

  async pendingOfflineCount(): Promise<number> {
    return this.withQueueLock(async () => (await this.queueStore.load()).length);
  }

  async flushOfflineQueue(options?: FlushOfflineQueueOptions): Promise<FlushOfflineQueueResult> {
    // Held for the whole flush: enqueues and other flushes serialise behind
    // the network waits instead of interleaving a read-modify-write.
    return this.withQueueLock(async () => {
      const items = await this.queueStore.load();
      const nowMs = this.nowMs();
      if (options?.force !== true && this.retryAfterUntilMs > nowMs) {
        return { flushed: 0, remaining: items.length, retryAfterMs: this.retryAfterUntilMs - nowMs };
      }
      // Snapshot bodies are canonicalised ONCE, before any POST: a flush
      // never re-stringifies a caller-mutable object.
      const bodies = items.map(queueEntryBody);
      const flushedBodies: string[] = [];
      let flushed = 0;

      for (let i = 0; i < items.length; i += 1) {
        const body = bodies[i];
        if (body === null) {
          // Unserializable legacy entry: cannot be sent; retain it below.
          continue;
        }
        let res: RawResponse;
        try {
          res = await this.fetchWithTimeout(
            `${this.rpcUrl}/v1/tx`,
            {
              method: "POST",
              headers: { "content-type": "application/json" },
              body,
              redirect: "manual",
            },
            this.requestTimeoutMs,
          );
        } catch {
          // Transient transport failure: stop here and preserve this tx plus
          // every not-yet-attempted tx, in order. Never keep hammering a dead
          // node and never attempt later (higher-nonce) txs out of order.
          break;
        }
        if ((res.status >= 300 && res.status < 400) || res.status === 0) {
          // Uncertain outcome across a redirect: retain and stop. A later
          // flush retries the original URL with the identical bytes; the
          // redirect is never followed with a re-sent signed body.
          break;
        }
        if (res.status === 429 || res.status === 503 || res.status === 502 || res.status === 504) {
          const retryAfterMs = parseRetryAfterMs(res.headers.get("retry-after"), this.nowMs());
          if (retryAfterMs !== undefined) {
            this.retryAfterUntilMs = Math.max(this.retryAfterUntilMs, this.nowMs() + retryAfterMs);
          }
          break;
        }
        const responseBody = parseBodyOr(res, {});
        if (res.ok || res.status === 409 || res.status === 202) {
          flushed += 1;
          flushedBodies.push(body);
        } else if (res.status === 400 && isAlreadyAppliedInvalidNonce(responseBody)) {
          // This queued entry was sent before with an uncertain outcome
          // (only such txs are queued). The node reports its nonce already
          // consumed (got < expected): it WAS applied and only the
          // confirmation was lost. Retire it instead of retrying forever.
          // A future nonce (got > expected) does not match and is retained
          // as a definite rejection below.
          flushed += 1;
          flushedBodies.push(body);
        } else {
          // Definite rejection: retain for the caller to inspect/repair instead
          // of silently dropping it, but do not block later queued txs forever.
          continue;
        }
      }

      // Removal of flushed entries. When the store implements the atomic
      // `retireBodies`, removing one occurrence per flushed body happens
      // inside that single store operation against the CURRENT array, so
      // an entry enqueued meanwhile by another instance/tab sharing the
      // store survives. A load-then-save here (even reloading first) has
      // a window between the load and the save where such an enqueue is
      // overwritten, so it is kept ONLY as the fallback for third-party
      // stores without the atomic ops, under this instance's queue lock:
      // it preserves same-instance writers, and must not be read as
      // promising cross-instance preservation. Never a blind save([]) of
      // in-memory remainders in either path.
      let remainingCount: number;
      const queueStore = this.queueStore;
      if (typeof queueStore.retireBodies === "function") {
        await queueStore.retireBodies([...flushedBodies]);
        // Read-only recount for the result shape; no write follows it, so
        // a concurrent cross-instance enqueue cannot be lost by it (it can
        // at most be counted if it lands before this load).
        remainingCount = (await queueStore.load()).length;
      } else {
        const current = await queueStore.load();
        const retireCounts = new Map<string, number>();
        for (const flushedBody of flushedBodies) {
          retireCounts.set(flushedBody, (retireCounts.get(flushedBody) ?? 0) + 1);
        }
        const remaining: unknown[] = [];
        for (const entry of current) {
          const entryBody = queueEntryBody(entry);
          if (entryBody !== null) {
            const pendingRetire = retireCounts.get(entryBody) ?? 0;
            if (pendingRetire > 0) {
              retireCounts.set(entryBody, pendingRetire - 1);
              continue;
            }
            remaining.push(entryBody);
          } else {
            remaining.push(entry);
          }
        }

        await queueStore.save(remaining);
        remainingCount = remaining.length;
      }
      if (remainingCount === 0) this.retryAfterUntilMs = 0;
      const waitMs = this.retryAfterUntilMs - this.nowMs();
      return waitMs > 0 && remainingCount > 0
        ? { flushed, remaining: remainingCount, retryAfterMs: waitMs }
        : { flushed, remaining: remainingCount };
    });
  }

  /**
   * Enqueues an already-canonical signed-tx string. Entries are stored as
   * the immutable canonical string itself: no later re-stringify of a
   * mutable object, and de-duplication identity is that canonical string
   * (key order normalised), not a fresh stringify of an object. When the
   * store implements `appendIfAbsent` the append itself is that one atomic
   * store operation; the load above is only a de-duplication/cap
   * pre-check (see the inline note on the cap).
   */
  private async enqueueCanonical(canonical: string): Promise<"added" | "duplicate" | "full"> {
    return this.withQueueLock(async () => {
      const items = await this.queueStore.load();
      for (const item of items) {
        if (queueEntryBody(item) === canonical) return "duplicate";
      }
      // Best-effort cap pre-check on a possibly stale snapshot: another
      // instance sharing the store may enqueue between this load and the
      // atomic append below, so the local cap can be exceeded by
      // concurrent cross-instance enqueues. The node's own cap is the
      // authoritative bound; this check only stops unbounded growth from
      // a single instance's queue.
      if (items.length >= this.maxOfflineQueueSize) return "full";
      const queueStore = this.queueStore;
      if (typeof queueStore.appendIfAbsent === "function") {
        // Authoritative de-duplication against the store's CURRENT array,
        // inside the store's single atomic step (see OfflineQueueStore).
        return queueStore.appendIfAbsent(canonical);
      }
      // Fallback for third-party stores without the atomic ops: canonicalise
      // the loaded snapshot and save it back, under this instance's lock
      // only (no cross-instance guarantee).
      const next = items.map((item) => queueEntryBody(item) ?? item);
      next.push(canonical);
      await this.queueStore.save(next);
      return "added";
    });
  }
}

export * from "./queueStores.ts";
export * from "./batchAttestor.ts";

export { signAttestation } from "./signer.ts";
export type { AttestationPayload, SignedAttestation } from "./signer.ts";

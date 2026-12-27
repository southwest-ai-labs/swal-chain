/**
 * Reusable zero-PII batch attestation adapter for the SWAL Commercial Triad
 * (`Fi'ze`, `Shelf`, `Gara-G`).
 *
 * Accumulates local operational events (IDs, timestamps, integer totals ONLY — zero PII),
 * computes a deterministic SHA-256 `batch_hash` once `batchSize` (default 25) or `maxAgeMs`
 * (default 15 min) is reached, and submits `AttestEvent` or `DelegatedAttestEvent` via
 * `SwalChainClient.submitTx()`.
 */

import { MemoryQueueStore, type QueueStore } from './queueStores.ts';

/** Matches `swal_chain::crypto::AppSource` serde wire representation. */
export type AppSource = 'Fize' | 'Shelf' | 'GaraG' | { Custom: string };

/**
 * Strictly sanitized local operational event (ZERO PII).
 * Only opaque IDs, integer timestamps, and integer aggregated totals are permitted.
 */
export interface OperationalEvent {
  /** Opaque local event identifier (UUID or monotonic local key). */
  eventId: string;
  /** Operational category (e.g. "pos_ticket", "inventory_delta", "fleet_trip"). */
  kind: string;
  /** Unix timestamp in whole seconds (integer >= 0). */
  timestampSec: number;
  /** Aggregated integer total (e.g. cents, item count, or meters — no floats). */
  totalUnits: number;
  /** Optional opaque instance/store hash (non-PII). */
  instanceHash?: string;
}

export interface QueuedOperationalEvent {
  event: OperationalEvent;
  enqueuedAtMs: number;
}

export interface BatchAttestInput {
  app: AppSource;
  batchHash: string;
  recordCount: number;
  eventTimestamp: number;
  aggregatedTotalUnits: number;
}

/** Structural interface matching `SwalChainClient.submitTx()` in `@swal/chain-client`. */
export interface SwalChainSubmitter<TTx = unknown, TResult = unknown> {
  submitTx(tx: TTx): Promise<TResult>;
}

export interface BatchFlushResult<TResult = unknown> {
  flushed: boolean;
  reason: 'batch_size' | 'max_age' | 'manual' | 'not_due' | 'empty';
  batchHash?: string;
  recordCount: number;
  aggregatedTotalUnits: number;
  submitResult?: TResult;
}

export interface BatchAttestorConfig<TTx = unknown, TResult = unknown> {
  app: AppSource;
  client: SwalChainSubmitter<TTx, TResult>;
  /**
   * Builds and signs an `AttestEvent` or `DelegatedAttestEvent` (`SWAL Vault` SessionDelegation)
   * ready to pass to `SwalChainClient.submitTx()`.
   */
  signAttestTx: (input: BatchAttestInput) => Promise<TTx> | TTx;
  /** Optional custom hash function (defaults to deterministic SHA-256 `computeBatchHashHex`). */
  computeBatchHash?: (events: readonly OperationalEvent[]) => Promise<string> | string;
  /** Persistent queue store (`LocalStorageQueueStore` or `IndexedDbQueueStore`). */
  queueStore?: QueueStore<QueuedOperationalEvent>;
  /** Trigger flush automatically once queue reaches this size (default: 25). */
  batchSize?: number;
  /** Trigger flush automatically once oldest event exceeds this age in ms (default: 15 min). */
  maxAgeMs?: number;
  /** Injectable clock for deterministic testing (default: `Date.now`). */
  nowMs?: () => number;
}

export const DEFAULT_BATCH_SIZE = 25;
export const DEFAULT_MAX_AGE_MS = 15 * 60 * 1000;

const ALLOWED_EVENT_KEYS = new Set([
  'eventId',
  'kind',
  'timestampSec',
  'totalUnits',
  'instanceHash',
]);

const FORBIDDEN_PII_SUBSTRINGS = [
  'email',
  'phone',
  'tel',
  'name',
  'nombre',
  'address',
  'direccion',
  'dni',
  'cedula',
  'nit',
  'ssn',
  'customer',
  'cliente',
  'card',
  'password',
  'secret',
];

/**
 * Validates that an event contains ONLY whitelisted non-PII fields and integer math.
 */
export function validateOperationalEvent(raw: OperationalEvent): OperationalEvent {
  if (!raw || typeof raw !== 'object') {
    throw new Error('OperationalEvent must be a non-null object');
  }
  for (const key of Object.keys(raw)) {
    if (!ALLOWED_EVENT_KEYS.has(key)) {
      const lower = key.toLowerCase();
      const isPii = FORBIDDEN_PII_SUBSTRINGS.some((s) => lower.includes(s));
      throw new Error(
        isPii
          ? `Rejected PII field "${key}" in OperationalEvent (zero-PII policy)`
          : `Rejected unexpected field "${key}" in OperationalEvent`,
      );
    }
  }
  if (typeof raw.eventId !== 'string' || raw.eventId.trim().length === 0) {
    throw new Error('OperationalEvent.eventId must be a non-empty string');
  }
  if (typeof raw.kind !== 'string' || raw.kind.trim().length === 0) {
    throw new Error('OperationalEvent.kind must be a non-empty string');
  }
  if (!Number.isSafeInteger(raw.timestampSec) || raw.timestampSec < 0) {
    throw new Error('OperationalEvent.timestampSec must be a non-negative safe integer');
  }
  if (!Number.isSafeInteger(raw.totalUnits) || raw.totalUnits < 0) {
    throw new Error('OperationalEvent.totalUnits must be a non-negative safe integer (no floats)');
  }
  if (raw.instanceHash !== undefined && typeof raw.instanceHash !== 'string') {
    throw new Error('OperationalEvent.instanceHash must be a string when provided');
  }

  return {
    eventId: raw.eventId.trim(),
    kind: raw.kind.trim(),
    timestampSec: raw.timestampSec,
    totalUnits: raw.totalUnits,
    ...(raw.instanceHash !== undefined ? { instanceHash: raw.instanceHash.trim() } : {}),
  };
}

/**
 * Deterministic SHA-256 batch hash (`[0-9a-f]{64}`) over canonicalized operational events.
 * Uses WebCrypto (`crypto.subtle`) in browsers/Workers and falls back to `node:crypto` in Node.js.
 */
export async function computeBatchHashHex(
  app: AppSource,
  events: readonly OperationalEvent[],
): Promise<string> {
  const canonicalEvents = [...events]
    .map(validateOperationalEvent)
    .sort((a, b) => a.eventId.localeCompare(b.eventId))
    .map((e) => ({
      eventId: e.eventId,
      instanceHash: e.instanceHash ?? '',
      kind: e.kind,
      timestampSec: e.timestampSec,
      totalUnits: e.totalUnits,
    }));

  const preimage = JSON.stringify({
    domain: 'SWAL_BATCH_ATTEST_V1',
    app,
    events: canonicalEvents,
  });
  const bytes = new TextEncoder().encode(preimage);

  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.subtle) {
    const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
    return bytesToHex(new Uint8Array(digest));
  }

  const nodeCrypto = await import('node:crypto');
  return nodeCrypto.createHash('sha256').update(bytes).digest('hex');
}

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export class BatchAttestor<TTx = unknown, TResult = unknown> {
  private readonly app: AppSource;
  private readonly client: SwalChainSubmitter<TTx, TResult>;
  private readonly signAttestTx: (input: BatchAttestInput) => Promise<TTx> | TTx;
  private readonly computeBatchHash: (events: readonly OperationalEvent[]) => Promise<string> | string;
  private readonly queueStore: QueueStore<QueuedOperationalEvent>;
  private readonly batchSize: number;
  private readonly maxAgeMs: number;
  private readonly nowMs: () => number;
  private flushing = false;

  constructor(config: BatchAttestorConfig<TTx, TResult>) {
    this.app = config.app;
    this.client = config.client;
    this.signAttestTx = config.signAttestTx;
    this.computeBatchHash =
      config.computeBatchHash ?? ((events) => computeBatchHashHex(config.app, events));
    this.queueStore = config.queueStore ?? new MemoryQueueStore<QueuedOperationalEvent>();
    this.batchSize = config.batchSize ?? DEFAULT_BATCH_SIZE;
    this.maxAgeMs = config.maxAgeMs ?? DEFAULT_MAX_AGE_MS;
    this.nowMs = config.nowMs ?? (() => Date.now());

    if (!Number.isSafeInteger(this.batchSize) || this.batchSize <= 0) {
      throw new Error('batchSize must be a positive integer');
    }
    if (!Number.isSafeInteger(this.maxAgeMs) || this.maxAgeMs <= 0) {
      throw new Error('maxAgeMs must be a positive integer');
    }
  }

  /** Returns the current number of buffered operational events awaiting attestation. */
  async pendingCount(): Promise<number> {
    const items = await this.queueStore.load();
    return items.length;
  }

  /**
   * Records a zero-PII operational event, deduplicates by `eventId`, persists it locally,
   * and triggers an automatic flush if `batchSize` or `maxAgeMs` is reached.
   */
  async recordEvent(rawEvent: OperationalEvent): Promise<BatchFlushResult<TResult>> {
    const event = validateOperationalEvent(rawEvent);
    const items = await this.queueStore.load();
    const alreadyQueued = items.some((entry) => entry.event.eventId === event.eventId);
    if (!alreadyQueued) {
      items.push({ event, enqueuedAtMs: this.nowMs() });
      await this.queueStore.save(items);
    }
    return this.flushIfDue();
  }

  /**
   * Checks whether `batchSize` or `maxAgeMs` has been reached and flushes if due.
   * Safe to invoke periodically from a PWA timer or Service Worker Background Sync.
   */
  async flushIfDue(): Promise<BatchFlushResult<TResult>> {
    const items = await this.queueStore.load();
    if (items.length === 0) {
      return { flushed: false, reason: 'empty', recordCount: 0, aggregatedTotalUnits: 0 };
    }
    if (items.length >= this.batchSize) {
      return this.flushInternal('batch_size');
    }
    const oldest = items.reduce(
      (min, cur) => (cur.enqueuedAtMs < min ? cur.enqueuedAtMs : min),
      items[0].enqueuedAtMs,
    );
    if (this.nowMs() - oldest >= this.maxAgeMs) {
      return this.flushInternal('max_age');
    }
    return { flushed: false, reason: 'not_due', recordCount: 0, aggregatedTotalUnits: 0 };
  }

  /** Forces an immediate batch attestation of all currently queued events. */
  async flushNow(): Promise<BatchFlushResult<TResult>> {
    return this.flushInternal('manual');
  }

  private async flushInternal(
    reason: 'batch_size' | 'max_age' | 'manual',
  ): Promise<BatchFlushResult<TResult>> {
    if (this.flushing) {
      return { flushed: false, reason: 'not_due', recordCount: 0, aggregatedTotalUnits: 0 };
    }
    this.flushing = true;
    try {
      const snapshot = await this.queueStore.load();
      if (snapshot.length === 0) {
        return { flushed: false, reason: 'empty', recordCount: 0, aggregatedTotalUnits: 0 };
      }

      const events = snapshot.map((item) => item.event);
      const batchHash = await this.computeBatchHash(events);
      const eventTimestamp = events.reduce(
        (maxTs, ev) => (ev.timestampSec > maxTs ? ev.timestampSec : maxTs),
        0,
      );
      const aggregatedTotalUnits = events.reduce((acc, ev) => acc + ev.totalUnits, 0);

      const signedTx = await this.signAttestTx({
        app: this.app,
        batchHash,
        recordCount: events.length,
        eventTimestamp,
        aggregatedTotalUnits,
      });

      const submitResult = await this.client.submitTx(signedTx);

      // Remove only the events included in this flushed batch (safe under concurrent writes).
      const flushedIds = new Set(events.map((ev) => ev.eventId));
      const latest = await this.queueStore.load();
      const remaining = latest.filter((entry) => !flushedIds.has(entry.event.eventId));
      await this.queueStore.save(remaining);

      return {
        flushed: true,
        reason,
        batchHash,
        recordCount: events.length,
        aggregatedTotalUnits,
        submitResult,
      };
    } finally {
      this.flushing = false;
    }
  }
}

/** Pre-configured factory for `Fi'ze` (POS and kitchen tickets). */
export function createFizeBatchAttestor<TTx = unknown, TResult = unknown>(
  config: Omit<BatchAttestorConfig<TTx, TResult>, 'app'>,
): BatchAttestor<TTx, TResult> {
  return new BatchAttestor({ ...config, app: 'Fize' });
}

/** Pre-configured factory for `Shelf` (inventory). */
export function createShelfBatchAttestor<TTx = unknown, TResult = unknown>(
  config: Omit<BatchAttestorConfig<TTx, TResult>, 'app'>,
): BatchAttestor<TTx, TResult> {
  return new BatchAttestor({ ...config, app: 'Shelf' });
}

/** Pre-configured factory for `Gara-G` (fleet telemetry and maintenance). */
export function createGaraGBatchAttestor<TTx = unknown, TResult = unknown>(
  config: Omit<BatchAttestorConfig<TTx, TResult>, 'app'>,
): BatchAttestor<TTx, TResult> {
  return new BatchAttestor({ ...config, app: 'GaraG' });
}

import assert from 'node:assert/strict';
import test from 'node:test';

import {
  BatchAttestor,
  computeBatchHashHex,
  createFizeBatchAttestor,
  validateOperationalEvent,
  type BatchAttestInput,
  type OperationalEvent,
  type QueuedOperationalEvent,
} from '../src/batchAttestor.ts';
import { LocalStorageQueueStore, type StorageLike } from '../src/queueStores.ts';

function createMockStorage(): StorageLike & { dump: Map<string, string> } {
  const dump = new Map<string, string>();
  return {
    dump,
    getItem: (k) => dump.get(k) ?? null,
    setItem: (k, v) => {
      dump.set(k, v);
    },
    removeItem: (k) => {
      dump.delete(k);
    },
  };
}

test('validateOperationalEvent rejects PII fields and floating-point totals', () => {
  assert.throws(
    () =>
      validateOperationalEvent({
        eventId: 'evt-1',
        kind: 'pos_sale',
        timestampSec: 1700000000,
        totalUnits: 1200,
        // @ts-expect-error deliberate PII injection test
        customerEmail: 'alice@example.com',
      }),
    /zero-PII policy/i,
  );

  assert.throws(
    () =>
      validateOperationalEvent({
        eventId: 'evt-2',
        kind: 'pos_sale',
        timestampSec: 1700000000,
        totalUnits: 12.5,
      }),
    /safe integer/i,
  );
});

test('BatchAttestor flushes automatically at batchSize with deterministic SHA-256 hash', async () => {
  const storage = createMockStorage();
  const queueStore = new LocalStorageQueueStore<QueuedOperationalEvent>('swal:fize:queue', storage);
  const submitted: BatchAttestInput[] = [];

  const attestor = createFizeBatchAttestor<BatchAttestInput, { queued: boolean }>({
    batchSize: 3,
    maxAgeMs: 15 * 60 * 1000,
    queueStore,
    nowMs: () => 1_700_000_000_000,
    signAttestTx: (input) => input,
    client: {
      async submitTx(tx) {
        submitted.push(tx);
        return { queued: false };
      },
    },
  });

  const ev1: OperationalEvent = {
    eventId: 'pos-001',
    kind: 'pos_ticket',
    timestampSec: 1_700_000_010,
    totalUnits: 2500,
  };
  const ev2: OperationalEvent = {
    eventId: 'pos-002',
    kind: 'pos_ticket',
    timestampSec: 1_700_000_020,
    totalUnits: 1500,
  };
  const ev3: OperationalEvent = {
    eventId: 'pos-003',
    kind: 'pos_ticket',
    timestampSec: 1_700_000_030,
    totalUnits: 1000,
  };

  const r1 = await attestor.recordEvent(ev1);
  assert.equal(r1.flushed, false);
  // Duplicate eventId is ignored idempotently.
  const r1Dup = await attestor.recordEvent(ev1);
  assert.equal(r1Dup.flushed, false);
  assert.equal(await attestor.pendingCount(), 1);

  const r2 = await attestor.recordEvent(ev2);
  assert.equal(r2.flushed, false);
  assert.equal(await attestor.pendingCount(), 2);

  const r3 = await attestor.recordEvent(ev3);
  assert.equal(r3.flushed, true);
  assert.equal(r3.reason, 'batch_size');
  assert.equal(r3.recordCount, 3);
  assert.equal(r3.aggregatedTotalUnits, 5000);
  assert.equal(await attestor.pendingCount(), 0);
  assert.equal(submitted.length, 1);

  const expectedHash = await computeBatchHashHex('Fize', [ev3, ev1, ev2]);
  assert.equal(r3.batchHash, expectedHash);
  assert.equal(submitted[0].batchHash, expectedHash);
  assert.equal(submitted[0].eventTimestamp, 1_700_000_030);
});

test('BatchAttestor flushes on maxAgeMs and preserves queue if submitTx throws', async () => {
  let clockMs = 1_700_000_000_000;
  let shouldFail = true;
  const storage = createMockStorage();
  const queueStore = new LocalStorageQueueStore<QueuedOperationalEvent>('swal:shelf:queue', storage);
  const submitted: BatchAttestInput[] = [];

  const attestor = new BatchAttestor<BatchAttestInput, { queued: boolean }>({
    app: 'Shelf',
    batchSize: 25,
    maxAgeMs: 15 * 60 * 1000,
    queueStore,
    nowMs: () => clockMs,
    signAttestTx: (input) => input,
    client: {
      async submitTx(tx) {
        if (shouldFail) {
          throw new Error('local wallet locked');
        }
        submitted.push(tx);
        return { queued: true };
      },
    },
  });

  await attestor.recordEvent({
    eventId: 'inv-100',
    kind: 'stock_delta',
    timestampSec: 1_700_000_000,
    totalUnits: 40,
  });

  // 10 minutes later: not due yet.
  clockMs += 10 * 60 * 1000;
  const notDue = await attestor.flushIfDue();
  assert.equal(notDue.flushed, false);
  assert.equal(notDue.reason, 'not_due');

  // 15 minutes later: due, but submitTx throws -> queue MUST stay intact.
  clockMs += 5 * 60 * 1000;
  await assert.rejects(() => attestor.flushIfDue(), /local wallet locked/);
  assert.equal(await attestor.pendingCount(), 1);

  // Retry succeeds -> queue drains cleanly.
  shouldFail = false;
  const flushed = await attestor.flushIfDue();
  assert.equal(flushed.flushed, true);
  assert.equal(flushed.reason, 'max_age');
  assert.equal(flushed.recordCount, 1);
  assert.equal(submitted.length, 1);
  assert.equal(await attestor.pendingCount(), 0);
});

test('LocalStorageQueueStore quarantines corrupted JSON without crashing PWA', async () => {
  const storage = createMockStorage();
  storage.setItem('swal:garag:queue', '{corrupted-json');
  const store = new LocalStorageQueueStore<QueuedOperationalEvent>('swal:garag:queue', storage);

  const loaded = await store.load();
  assert.deepEqual(loaded, []);
  assert.equal(storage.getItem('swal:garag:queue'), null);
  assert.equal(storage.getItem('swal:garag:queue:corrupt'), '{corrupted-json');
});

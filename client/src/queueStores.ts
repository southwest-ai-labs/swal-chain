/**
 * Persistent queue storage adapters for `@swal/chain-client` PWAs (`Fi'ze`, `Shelf`, `Gara-G`).
 * Zero external dependencies — works in Browser PWAs (`localStorage` / `IndexedDB`) and Node.js.
 */

export interface QueueStore<T> {
  load(): Promise<T[]>;
  save(items: readonly T[]): Promise<void>;
  clear(): Promise<void>;
  /**
   * Atomically removes exactly one occurrence of each entry in `bodies`
   * (canonical string identities, see `entryBodyOf`) from the store's
   * CURRENT array. Entries enqueued by another instance/tab sharing the
   * store between the caller's flush snapshot and this call must survive:
   * implementations perform the read, the removal and the write as a
   * single atomic step (one IndexedDB readwrite transaction, one
   * synchronous localStorage read-modify-write, or one synchronous
   * in-memory mutation), never as a load awaited separately from a save.
   * Optional for backwards compatibility with third-party stores: callers
   * fall back to load/filter/save under their own instance lock, which
   * does NOT preserve other instances' writes. Built-in stores implement it.
   */
  retireBodies?(bodies: string[]): Promise<void>;
  /**
   * Atomically appends `body` (a canonical signed-tx string) only when no
   * entry with that canonical identity is already present in the store's
   * current array. Same single-atomic-step requirement as `retireBodies`.
   * Optional for backwards compatibility; built-in stores implement it.
   */
  appendIfAbsent?(body: string): Promise<"added" | "duplicate">;
}

/** Canonical JSON encoding for body matching, or null when not encodable. */
function canonicalBodyStringify(value: unknown): string | null {
  const seen = new Set<object>();
  const walk = (v: unknown): string | null => {
    if (v === null) return "null";
    switch (typeof v) {
      case "string":
        return JSON.stringify(v);
      case "number":
        return Number.isFinite(v) ? JSON.stringify(v) : null;
      case "boolean":
        return v ? "true" : "false";
      case "object": {
        if (seen.has(v)) return null;
        seen.add(v);
        try {
          if (Array.isArray(v)) {
            const parts: string[] = [];
            for (const item of v) {
              const part = walk(item);
              if (part === null) return null;
              parts.push(part);
            }
            return `[${parts.join(",")}]`;
          }
          const proto = Object.getPrototypeOf(v) as unknown;
          if (proto !== Object.prototype && proto !== null) return null;
          const record = v as Record<string, unknown>;
          const parts: string[] = [];
          for (const key of Object.keys(record).sort()) {
            const part = walk(record[key]);
            if (part === null) return null;
            parts.push(`${JSON.stringify(key)}:${part}`);
          }
          return `{${parts.join(",")}}`;
        } finally {
          seen.delete(v);
        }
      }
      default:
        return null;
    }
  };
  return walk(value);
}

/** Canonical queue identity for a stored entry, or null if it cannot be encoded. */
function entryBodyOf(entry: unknown): string | null {
  if (typeof entry === "string") {
    try {
      return canonicalBodyStringify(JSON.parse(entry) as unknown) ?? entry;
    } catch {
      return entry;
    }
  }
  return canonicalBodyStringify(entry);
}

/** Removes one occurrence per body (counted with multiplicity), keeping the rest as-is. */
function retireOneEach<T>(items: readonly T[], bodies: readonly string[]): T[] {
  const counts = new Map<string, number>();
  for (const body of bodies) counts.set(body, (counts.get(body) ?? 0) + 1);
  const next: T[] = [];
  for (const entry of items) {
    const body = entryBodyOf(entry);
    if (body !== null) {
      const pending = counts.get(body) ?? 0;
      if (pending > 0) {
        counts.set(body, pending - 1);
        continue;
      }
    }
    next.push(entry);
  }
  return next;
}

function containsBody<T>(items: readonly T[], body: string): boolean {
  return items.some((entry) => entryBodyOf(entry) === body);
}

/** Minimal `Storage`-compatible interface (matches `window.localStorage`). */
export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

/** In-memory queue store for unit tests, SSR, or ephemeral workers. */
export class MemoryQueueStore<T> implements QueueStore<T> {
  private items: T[] = [];

  async load(): Promise<T[]> {
    return [...this.items];
  }

  async save(items: readonly T[]): Promise<void> {
    this.items = [...items];
  }

  async clear(): Promise<void> {
    this.items = [];
  }

  // No awaits between read and mutation: the whole body runs in one JS
  // turn, so concurrent instances sharing this store cannot interleave.
  async retireBodies(bodies: string[]): Promise<void> {
    this.items = retireOneEach(this.items, bodies);
  }

  async appendIfAbsent(body: string): Promise<"added" | "duplicate"> {
    if (containsBody(this.items, body)) return "duplicate";
    this.items = [...this.items, body as unknown as T];
    return "added";
  }
}

/**
 * `localStorage`-backed queue store with corruption quarantine fallback.
 * If stored JSON is corrupted, it moves the raw payload to `${storageKey}:corrupt`
 * and returns an empty array instead of crashing the PWA.
 */
export class LocalStorageQueueStore<T> implements QueueStore<T> {
  private readonly storageKey: string;
  private readonly storage: StorageLike;

  constructor(storageKey: string, storage?: StorageLike) {
    const resolved =
      storage ??
      (typeof globalThis !== 'undefined' && 'localStorage' in globalThis
        ? (globalThis as unknown as { localStorage: StorageLike }).localStorage
        : undefined);
    if (!resolved) {
      throw new Error(
        'LocalStorageQueueStore requires window.localStorage or an injected StorageLike instance',
      );
    }
    this.storageKey = storageKey;
    this.storage = resolved;
  }

  private loadSync(): T[] {
    const raw = this.storage.getItem(this.storageKey);
    if (!raw) {
      return [];
    }
    try {
      const parsed: unknown = JSON.parse(raw);
      if (!Array.isArray(parsed)) {
        this.quarantineCorrupt(raw);
        return [];
      }
      return parsed as T[];
    } catch {
      this.quarantineCorrupt(raw);
      return [];
    }
  }

  private saveSync(items: readonly T[]): void {
    this.storage.setItem(this.storageKey, JSON.stringify(items));
  }

  async load(): Promise<T[]> {
    return this.loadSync();
  }

  async save(items: readonly T[]): Promise<void> {
    this.saveSync(items);
  }

  // Synchronous get + modify + set with no awaits in between: atomic per
  // JS task, so another instance sharing this storageKey cannot sneak an
  // enqueue between the read and the write.
  async retireBodies(bodies: string[]): Promise<void> {
    this.saveSync(retireOneEach(this.loadSync(), bodies));
  }

  async appendIfAbsent(body: string): Promise<"added" | "duplicate"> {
    const items = this.loadSync();
    if (containsBody(items, body)) return "duplicate";
    this.saveSync([...items, body as unknown as T]);
    return "added";
  }

  async clear(): Promise<void> {
    this.storage.removeItem(this.storageKey);
  }

  private quarantineCorrupt(raw: string): void {
    try {
      this.storage.setItem(`${this.storageKey}:corrupt`, raw);
      this.storage.removeItem(this.storageKey);
    } catch {
      // Ignore quota errors while quarantining corrupted payload.
    }
  }
}

/**
 * Native `IndexedDB`-backed queue store for offline-first PWAs (`Fi'ze`, `Shelf`, `Gara-G`).
 * Persists the entire pending batch array atomically under a single key in an object store.
 */
export class IndexedDbQueueStore<T> implements QueueStore<T> {
  private readonly dbName: string;
  private readonly storeName: string;
  private readonly recordKey: string;
  private readonly idbFactory: IDBFactory;

  constructor(options: {
    dbName?: string;
    storeName?: string;
    recordKey: string;
    idbFactory?: IDBFactory;
  }) {
    const factory =
      options.idbFactory ??
      (typeof globalThis !== 'undefined' && 'indexedDB' in globalThis
        ? (globalThis as unknown as { indexedDB: IDBFactory }).indexedDB
        : undefined);
    if (!factory) {
      throw new Error(
        'IndexedDbQueueStore requires globalThis.indexedDB or an injected IDBFactory',
      );
    }
    this.dbName = options.dbName ?? 'swal-chain-batch-attestor';
    this.storeName = options.storeName ?? 'pending_batches';
    this.recordKey = options.recordKey;
    this.idbFactory = factory;
  }

  private openDb(): Promise<IDBDatabase> {
    return new Promise((resolve, reject) => {
      const req = this.idbFactory.open(this.dbName, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(this.storeName)) {
          db.createObjectStore(this.storeName);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error ?? new Error('Failed to open IndexedDB'));
    });
  }

  async load(): Promise<T[]> {
    const db = await this.openDb();
    try {
      return await new Promise<T[]>((resolve, reject) => {
        const tx = db.transaction(this.storeName, 'readonly');
        const store = tx.objectStore(this.storeName);
        const req = store.get(this.recordKey);
        req.onsuccess = () => {
          const val: unknown = req.result;
          resolve(Array.isArray(val) ? (val as T[]) : []);
        };
        req.onerror = () => reject(req.error ?? new Error('IndexedDB load failed'));
      });
    } finally {
      db.close();
    }
  }

  async save(items: readonly T[]): Promise<void> {
    const db = await this.openDb();
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(this.storeName, 'readwrite');
        const store = tx.objectStore(this.storeName);
        const req = store.put([...items], this.recordKey);
        req.onsuccess = () => resolve();
        req.onerror = () => reject(req.error ?? new Error('IndexedDB save failed'));
      });
    } finally {
      db.close();
    }
  }

  /**
   * Runs `update` against the current record inside ONE readwrite
   * transaction (get + put on the single record key). IndexedDB serialises
   * readwrite transactions on the same object store across connections and
   * tabs, so no other instance's write can land between the get and the put.
   */
  private async updateInTransaction<R>(
    update: (current: T[]) => { next: T[]; result: R },
  ): Promise<R> {
    const db = await this.openDb();
    try {
      return await new Promise<R>((resolve, reject) => {
        const tx = db.transaction(this.storeName, 'readwrite');
        const store = tx.objectStore(this.storeName);
        const getReq = store.get(this.recordKey);
        getReq.onerror = () => reject(getReq.error ?? new Error('IndexedDB update load failed'));
        getReq.onsuccess = () => {
          let outcome: { next: T[]; result: R };
          try {
            const val: unknown = getReq.result;
            const current = Array.isArray(val) ? (val as T[]) : [];
            outcome = update(current);
          } catch (err) {
            reject(err instanceof Error ? err : new Error('IndexedDB update failed'));
            return;
          }
          const putReq = store.put([...outcome.next], this.recordKey);
          putReq.onsuccess = () => resolve(outcome.result);
          putReq.onerror = () => reject(putReq.error ?? new Error('IndexedDB update save failed'));
        };
        tx.onerror = () => reject(tx.error ?? new Error('IndexedDB update failed'));
        tx.onabort = () => reject(tx.error ?? new Error('IndexedDB update aborted'));
      });
    } finally {
      db.close();
    }
  }

  async retireBodies(bodies: string[]): Promise<void> {
    await this.updateInTransaction((current) => ({
      next: retireOneEach(current, bodies),
      result: undefined,
    }));
  }

  async appendIfAbsent(body: string): Promise<"added" | "duplicate"> {
    return this.updateInTransaction((current) => {
      if (containsBody(current, body)) {
        return { next: current, result: "duplicate" as const };
      }
      return { next: [...current, body as unknown as T], result: "added" as const };
    });
  }

  async clear(): Promise<void> {
    const db = await this.openDb();
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(this.storeName, 'readwrite');
        const store = tx.objectStore(this.storeName);
        const req = store.delete(this.recordKey);
        req.onsuccess = () => resolve();
        req.onerror = () => reject(req.error ?? new Error('IndexedDB clear failed'));
      });
    } finally {
      db.close();
    }
  }
}

import type { AppSource } from "./index.ts";

export interface AttestationPayload {
  app: AppSource;
  batch_hash: string;
  record_count: number;
  event_timestamp: number;
}

export interface SignedAttestation {
  sender: string;
  nonce: number;
  payload: { AttestEvent: AttestationPayload };
  signature: { Ed25519Strict: { signature: number[] } };
}

const encoder = new TextEncoder();

function hashBytes(hex: string): Uint8Array {
  if (typeof hex !== "string" || !/^[0-9a-f]{64}$/.test(hex)) {
    throw new TypeError("Expected a lowercase 32-byte hex value");
  }
  return Uint8Array.from(hex.match(/../g)!, (byte) => Number.parseInt(byte, 16));
}

/**
 * JSON-number fields (event_timestamp, record_count) must arrive as finite
 * safe-integer `number`s. A bigint timestamp would otherwise be silently
 * accepted by uint64 here and only explode later in JSON.stringify of the
 * signed wire object — after a signature was produced over different bytes
 * than the caller can send. Rejected up front, before signing.
 */
function assertJsonInteger(value: unknown, label: string, max: number): number {
  if (typeof value === "bigint") {
    throw new TypeError(`${label} must be a JSON number, not bigint`);
  }
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0 || value > max) {
    throw new RangeError(`${label} must be a safe integer between 0 and ${max}`);
  }
  return value;
}

function uint64(value: number | bigint): Uint8Array {
  if (typeof value === "bigint") {
    // Accepted only for chain_id (validated bigint at the call site);
    // nonce/timestamp call sites enforce `number` before reaching here.
  } else if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new RangeError("Expected a safe integer");
    }
  } else {
    throw new TypeError("Expected a safe integer or bigint");
  }
  const integer = BigInt(value);
  if (integer < 0n || integer > 0xffffffffffffffffn) {
    throw new RangeError("Integer exceeds the u64 range");
  }
  const bytes = new Uint8Array(8);
  new DataView(bytes.buffer).setBigUint64(0, integer, true);
  return bytes;
}

function uint32(value: number): Uint8Array {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new RangeError("Integer exceeds the u32 range");
  }
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value, true);
  return bytes;
}

function normalizeApp(app: unknown): AppSource {
  if (app === "Fize" || app === "Shelf" || app === "GaraG") return app;
  if (
    app !== null &&
    typeof app === "object" &&
    "Custom" in app &&
    typeof (app as { Custom: unknown }).Custom === "string"
  ) {
    return { Custom: (app as { Custom: string }).Custom };
  }
  throw new TypeError("Invalid app source");
}

function appBytes(app: AppSource): Uint8Array[] {
  switch (app) {
    case "Fize": return [Uint8Array.of(0)];
    case "Shelf": return [Uint8Array.of(1)];
    case "GaraG": return [Uint8Array.of(2)];
    default: {
      if (typeof app.Custom !== "string") throw new TypeError("Invalid app source");
      const name = encoder.encode(app.Custom);
      return [Uint8Array.of(3), uint32(name.length), name];
    }
  }
}

function assertSigningKey(privateKey: CryptoKey): void {
  // Web Crypto keys are opaque handles: this module never accepts, logs or
  // echoes raw key material, and rejects keys it can prove are unsuitable.
  if (privateKey === null || typeof privateKey !== "object") {
    throw new TypeError("Expected an Ed25519 CryptoKey");
  }
  const key = privateKey as CryptoKey;
  if (key.algorithm !== undefined && key.algorithm.name !== "Ed25519") {
    throw new TypeError("Expected an Ed25519 CryptoKey");
  }
  if (Array.isArray(key.usages) && key.usages.length > 0 && !key.usages.includes("sign")) {
    throw new TypeError("Expected a CryptoKey usable for signing");
  }
  if ("extractable" in key && key.extractable !== false) {
    throw new TypeError("Expected a non-extractable CryptoKey");
  }
}

/** Signs a direct attestation with a caller-owned Ed25519 Web Crypto key. */
export async function signAttestation(
  chainId: bigint,
  sender: string,
  nonce: number,
  input: AttestationPayload,
  privateKey: CryptoKey,
): Promise<SignedAttestation> {
  if (typeof chainId !== "bigint") {
    throw new TypeError("Expected chain_id as bigint");
  }
  if (typeof nonce !== "number" || !Number.isSafeInteger(nonce)) {
    throw new RangeError("Expected nonce as a safe integer");
  }
  if (input === null || typeof input !== "object") {
    throw new TypeError("Expected an attestation payload object");
  }
  assertSigningKey(privateKey);
  // Rebuild the payload from known fields only: unvalidated extra properties
  // on the input must not leak into the signed/returned wire object.
  const event: AttestationPayload = {
    app: normalizeApp(input.app),
    batch_hash: input.batch_hash,
    record_count: assertJsonInteger(input.record_count, "record_count", 0xffffffff),
    event_timestamp: assertJsonInteger(
      input.event_timestamp,
      "event_timestamp",
      Number.MAX_SAFE_INTEGER,
    ),
  };
  const chunks = [
    encoder.encode("SWAL_TX_V2"),
    uint64(chainId),
    hashBytes(sender),
    uint64(nonce),
    Uint8Array.of(4),
    ...appBytes(event.app),
    hashBytes(event.batch_hash),
    uint32(event.record_count),
    uint64(event.event_timestamp),
  ];
  const bytes = new Uint8Array(chunks.reduce((length, chunk) => length + chunk.length, 0));
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.length;
  }
  const signature = await crypto.subtle.sign("Ed25519", privateKey, bytes);
  return {
    sender,
    nonce,
    payload: { AttestEvent: event },
    signature: { Ed25519Strict: { signature: Array.from(new Uint8Array(signature)) } },
  };
}

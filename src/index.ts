export type Algorithm = 'sha256' | 'sha384' | 'sha512' | 'sha1';
export type SignatureEncoding = 'hex' | 'base64' | 'base64url';
export type Bytes = Uint8Array | ArrayBuffer;
/** A secret: raw bytes, or a string used as UTF-8 bytes. Decode provider-specific formats (e.g. whsec_ base64) before passing. */
export type Secret = string | Bytes;

export type VerifyOutcome =
  | { valid: true; keyIndex: number }
  | { valid: false; reason: 'invalid' | 'expired' | 'malformed' | 'unsupported-algorithm' | 'replayed' | 'no-secret'; message: string };

export interface VerifyOptions {
  /** The exact raw request body bytes. Never pass re-serialized JSON. Strings are rejected unless `allowStringPayload`. */
  payload: Bytes | string;
  /** Signature(s) extracted from the header by the caller (already split, prefix removed or set `prefix`). */
  signatures: string | readonly string[];
  /** One or more secrets; any match is valid (key rotation). */
  secrets: Secret | readonly Secret[];
  algorithm?: Algorithm;
  encoding?: SignatureEncoding;
  /** Prefix to strip from each signature, e.g. 'sha256='. Signatures without it are malformed. */
  prefix?: string;
  /** Unix timestamp (seconds) from the provider's signed header, when the protocol has one. */
  timestamp?: number | string;
  /** Allowed clock skew/age in seconds. Default 300. Only used with `timestamp`. */
  toleranceSeconds?: number;
  /** Current time in ms (for tests). */
  now?: number;
  /** Build the signed bytes from body and timestamp, e.g. `${t}.${body}` for Stripe. Default: the body only. */
  signedContent?: (payload: Uint8Array, timestamp: number | undefined) => Uint8Array;
  /** Message id used for replay detection together with `replayCache`. */
  messageId?: string;
  replayCache?: ReplayCache;
  allowStringPayload?: boolean;
}

const ALGS: Record<Algorithm, string> = { sha1: 'SHA-1', sha256: 'SHA-256', sha384: 'SHA-384', sha512: 'SHA-512' };
const SIZES: Record<Algorithm, number> = { sha1: 20, sha256: 32, sha384: 48, sha512: 64 };
const enc = new TextEncoder();

export const toBytes = (v: Bytes | string): Uint8Array => (typeof v === 'string' ? enc.encode(v) : v instanceof Uint8Array ? v : new Uint8Array(v));

export function concatBytes(...parts: (Uint8Array | string)[]): Uint8Array {
  const bytes = parts.map((p) => (typeof p === 'string' ? enc.encode(p) : p));
  const out = new Uint8Array(bytes.reduce((n, b) => n + b.length, 0));
  let o = 0;
  for (const b of bytes) {
    out.set(b, o);
    o += b.length;
  }
  return out;
}

export function decodeSignature(value: string, encoding: SignatureEncoding): Uint8Array | undefined {
  if (encoding === 'hex') {
    if (!/^(?:[0-9a-fA-F]{2})+$/.test(value)) return undefined;
    return Uint8Array.from(value.match(/../g) as string[], (h) => parseInt(h, 16));
  }
  const b64 = encoding === 'base64url' ? value.replace(/-/g, '+').replace(/_/g, '/') : value;
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64) || b64.length === 0) return undefined;
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
  try {
    return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
  } catch {
    return undefined;
  }
}

export function encodeSignature(bytes: Uint8Array, encoding: SignatureEncoding): string {
  if (encoding === 'hex') return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  const b64 = btoa(String.fromCharCode(...bytes));
  return encoding === 'base64' ? b64 : b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

const importKey = (secret: Secret, algorithm: Algorithm, usage: 'sign' | 'verify') =>
  crypto.subtle.importKey('raw', toBytes(secret) as BufferSource, { name: 'HMAC', hash: ALGS[algorithm] }, false, [usage]);

/** HMAC-sign content (for tests and outgoing webhooks). */
export async function sign(content: Bytes | string, secret: Secret, algorithm: Algorithm = 'sha256', encoding: SignatureEncoding = 'hex'): Promise<string> {
  const key = await importKey(secret, algorithm, 'sign');
  return encodeSignature(new Uint8Array(await crypto.subtle.sign('HMAC', key, toBytes(content) as BufferSource)), encoding);
}

const fail = (reason: Exclude<VerifyOutcome, { valid: true }>['reason'], message: string): VerifyOutcome => ({ valid: false, reason, message });

/**
 * Verify an HMAC webhook signature against the exact raw bytes. Fails closed on any problem.
 * Comparison uses Web Crypto `subtle.verify`, which compares in constant time.
 */
export async function verifySignature(options: VerifyOptions): Promise<VerifyOutcome> {
  const algorithm = options.algorithm ?? 'sha256';
  if (!(algorithm in ALGS)) return fail('unsupported-algorithm', `unsupported algorithm`);
  const encoding = options.encoding ?? 'hex';
  if (typeof options.payload === 'string' && !options.allowStringPayload) {
    return fail('malformed', 'payload must be the raw body bytes (Uint8Array/Buffer); set allowStringPayload if you are sure the string is the exact body');
  }
  const secrets = (Array.isArray(options.secrets) ? options.secrets : [options.secrets]) as Secret[];
  const usable = secrets.filter((s) => toBytes(s).length > 0);
  if (usable.length === 0) return fail('no-secret', 'no non-empty secret configured');

  let ts: number | undefined;
  if (options.timestamp !== undefined) {
    const raw = String(options.timestamp);
    if (!/^\d{1,12}$/.test(raw)) return fail('malformed', 'timestamp is not a unix time in seconds');
    ts = Number(raw);
  }

  const list = (typeof options.signatures === 'string' ? [options.signatures] : [...options.signatures]).slice(0, 16);
  const decoded: Uint8Array[] = [];
  for (const s of list) {
    let v = s.trim();
    if (options.prefix !== undefined) {
      if (!v.startsWith(options.prefix)) continue;
      v = v.slice(options.prefix.length);
    }
    const bytes = decodeSignature(v, encoding);
    if (bytes && bytes.length === SIZES[algorithm]) decoded.push(bytes);
  }
  if (decoded.length === 0) return fail('malformed', 'no well-formed signature found');

  const body = toBytes(options.payload);
  const content = options.signedContent ? options.signedContent(body, ts) : body;
  let match = -1;
  for (let k = 0; k < usable.length && match < 0; k++) {
    const key = await importKey(usable[k] as Secret, algorithm, 'verify');
    for (const sig of decoded) {
      if (await crypto.subtle.verify('HMAC', key, sig as BufferSource, content as BufferSource)) {
        match = secrets.indexOf(usable[k] as Secret);
        break;
      }
    }
  }
  if (match < 0) return fail('invalid', 'signature does not match');

  // Timestamp is checked only after the signature proves it was not tampered with.
  if (ts !== undefined) {
    const tolerance = options.toleranceSeconds ?? 300;
    const now = Math.floor((options.now ?? Date.now()) / 1000);
    if (Math.abs(now - ts) > tolerance) return fail('expired', `timestamp outside the ${tolerance}s tolerance`);
  }
  if (options.replayCache && options.messageId !== undefined) {
    if (!options.replayCache.checkAndStore(options.messageId, options.now ?? Date.now())) return fail('replayed', 'message id was already processed');
  }
  return { valid: true, keyIndex: match };
}

export interface ReplayCache {
  /** Returns false if the id was seen within the window; otherwise stores it and returns true. */
  checkAndStore(id: string, now?: number): boolean;
}

/** In-memory replay cache for a single process. Use a shared store (e.g. Redis SET NX EX) across instances. */
export function createMemoryReplayCache(options: { ttlMs?: number; maxEntries?: number } = {}): ReplayCache & { readonly size: number } {
  const ttl = options.ttlMs ?? 10 * 60_000;
  const max = options.maxEntries ?? 10_000;
  const seen = new Map<string, number>();
  return {
    get size() {
      return seen.size;
    },
    checkAndStore(id, now = Date.now()) {
      for (const [k, exp] of seen) {
        if (exp > now) break;
        seen.delete(k);
      }
      const exp = seen.get(id);
      if (exp !== undefined && exp > now) return false;
      seen.delete(id);
      seen.set(id, now + ttl);
      while (seen.size > max) seen.delete(seen.keys().next().value as string);
      return true;
    },
  };
}

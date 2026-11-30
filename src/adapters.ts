import { concatBytes, decodeSignature, verifySignature, type Bytes, type ReplayCache, type Secret, type VerifyOutcome } from './index.js';

/** Example adapters. They only parse documented header formats; check your provider's current docs. */

type Headers = Record<string, string | string[] | undefined> | { get(name: string): string | null };
function header(h: Headers, name: string): string | undefined {
  if (typeof (h as { get?: unknown }).get === 'function') return (h as { get(n: string): string | null }).get(name) ?? undefined;
  const rec = h as Record<string, string | string[] | undefined>;
  const v = rec[name] ?? rec[name.toLowerCase()];
  return Array.isArray(v) ? v[0] : v;
}
const malformed = (message: string): VerifyOutcome => ({ valid: false, reason: 'malformed', message });

/** GitHub: `X-Hub-Signature-256: sha256=<hex>` over the raw body. */
export function verifyGitHub(payload: Bytes, headers: Headers, secrets: Secret | Secret[]): Promise<VerifyOutcome> {
  const sig = header(headers, 'x-hub-signature-256');
  if (!sig) return Promise.resolve(malformed('missing X-Hub-Signature-256'));
  return verifySignature({ payload, signatures: sig, secrets, prefix: 'sha256=' });
}

/** Stripe: `Stripe-Signature: t=<ts>,v1=<hex>[,v1=...]`, signed content `${t}.${body}`. */
export function verifyStripe(payload: Bytes, headers: Headers, secrets: Secret | Secret[], options: { toleranceSeconds?: number; now?: number } = {}): Promise<VerifyOutcome> {
  const raw = header(headers, 'stripe-signature');
  if (!raw) return Promise.resolve(malformed('missing Stripe-Signature'));
  const parts = raw.split(',').map((p) => p.trim().split('='));
  const t = parts.find(([k]) => k === 't')?.[1];
  const v1 = parts.filter(([k]) => k === 'v1').map(([, v]) => v ?? '');
  if (!t || v1.length === 0) return Promise.resolve(malformed('Stripe-Signature needs t= and v1='));
  return verifySignature({ payload, signatures: v1, secrets, timestamp: t, signedContent: (body) => concatBytes(`${t}.`, body), ...options });
}

/**
 * Standard Webhooks (used by Svix and others): headers `webhook-id`, `webhook-timestamp`,
 * `webhook-signature: v1,<base64> [v1,<base64>]`, content `${id}.${timestamp}.${body}`, secret `whsec_<base64>`.
 */
export function verifyStandardWebhook(
  payload: Bytes,
  headers: Headers,
  secrets: string | string[],
  options: { toleranceSeconds?: number; now?: number; replayCache?: ReplayCache } = {},
): Promise<VerifyOutcome> {
  const id = header(headers, 'webhook-id');
  const ts = header(headers, 'webhook-timestamp');
  const sig = header(headers, 'webhook-signature');
  if (!id || !ts || !sig) return Promise.resolve(malformed('missing webhook-id, webhook-timestamp or webhook-signature'));
  const keys: Secret[] = [];
  for (const s of Array.isArray(secrets) ? secrets : [secrets]) {
    const bytes = decodeSignature(s.startsWith('whsec_') ? s.slice(6) : s, 'base64');
    if (!bytes) return Promise.resolve(malformed('secret is not whsec_<base64>'));
    keys.push(bytes);
  }
  return verifySignature({
    payload,
    signatures: sig.split(' ').filter(Boolean),
    prefix: 'v1,',
    encoding: 'base64',
    secrets: keys,
    timestamp: ts,
    messageId: id,
    signedContent: (body) => concatBytes(`${id}.${ts}.`, body),
    ...options,
  });
}

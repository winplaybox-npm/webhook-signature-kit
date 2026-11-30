import { describe, expect, it } from 'vitest';
import { concatBytes, createMemoryReplayCache, decodeSignature, encodeSignature, sign, verifySignature } from '../src/index.js';
import { verifyGitHub, verifyStandardWebhook, verifyStripe } from '../src/adapters.js';

const te = new TextEncoder();
const body = te.encode('{"event":"ping","amount":100}');

describe('official test vectors', () => {
  it('GitHub docs example', async () => {
    const payload = te.encode('Hello, World!');
    const sig = 'sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17';
    expect(await verifyGitHub(payload, { 'x-hub-signature-256': sig }, "It's a Secret to Everybody")).toEqual({ valid: true, keyIndex: 0 });
  });

  it('Standard Webhooks / Svix docs example', async () => {
    const headers = new Map([
      ['webhook-id', 'msg_p5jXN8AQM9LWM0D4loKWxJek'],
      ['webhook-timestamp', '1614265330'],
      ['webhook-signature', 'v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE='],
    ]);
    const h = { get: (n: string) => headers.get(n) ?? null };
    const out = await verifyStandardWebhook(te.encode('{"test": 2432232314}'), h, 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw', { now: 1614265330_000 });
    expect(out).toEqual({ valid: true, keyIndex: 0 });
  });
});

describe('verifySignature', () => {
  it('accepts a valid signature in every encoding and algorithm', async () => {
    for (const algorithm of ['sha1', 'sha256', 'sha384', 'sha512'] as const) {
      for (const encoding of ['hex', 'base64', 'base64url'] as const) {
        const sig = await sign(body, 'k', algorithm, encoding);
        expect(await verifySignature({ payload: body, signatures: sig, secrets: 'k', algorithm, encoding })).toEqual({ valid: true, keyIndex: 0 });
      }
    }
  });

  it('fails closed on tampered payload, wrong key and malformed signatures', async () => {
    const sig = await sign(body, 'secret');
    const tampered = te.encode('{"event":"ping","amount":999}');
    expect(await verifySignature({ payload: tampered, signatures: sig, secrets: 'secret' })).toMatchObject({ valid: false, reason: 'invalid' });
    expect(await verifySignature({ payload: body, signatures: sig, secrets: 'other' })).toMatchObject({ valid: false, reason: 'invalid' });
    expect(await verifySignature({ payload: body, signatures: sig.slice(0, -2), secrets: 'secret' })).toMatchObject({ reason: 'malformed' });
    expect(await verifySignature({ payload: body, signatures: 'zz' + sig.slice(2), secrets: 'secret' })).toMatchObject({ reason: 'malformed' });
    expect(await verifySignature({ payload: body, signatures: sig, secrets: 'secret', prefix: 'sha256=' })).toMatchObject({ reason: 'malformed' });
    expect(await verifySignature({ payload: body, signatures: sig, secrets: '' })).toMatchObject({ reason: 'no-secret' });
    expect(await verifySignature({ payload: body, signatures: sig, secrets: 'secret', algorithm: 'md5' as never })).toMatchObject({ reason: 'unsupported-algorithm' });
  });

  it('a single changed byte or whitespace-normalized JSON fails', async () => {
    const sig = await sign(body, 's');
    const reserialized = te.encode(JSON.stringify(JSON.parse(new TextDecoder().decode(body)), null, 1));
    expect((await verifySignature({ payload: reserialized, signatures: sig, secrets: 's' })).valid).toBe(false);
    const flipped = body.slice();
    flipped[3] = (flipped[3] as number) ^ 1;
    expect((await verifySignature({ payload: flipped, signatures: sig, secrets: 's' })).valid).toBe(false);
  });

  it('requires raw bytes unless string payloads are explicitly allowed', async () => {
    const sig = await sign('héllo', 's');
    expect(await verifySignature({ payload: 'héllo', signatures: sig, secrets: 's' })).toMatchObject({ reason: 'malformed' });
    expect(await verifySignature({ payload: 'héllo', signatures: sig, secrets: 's', allowStringPayload: true })).toMatchObject({ valid: true });
    expect(await verifySignature({ payload: te.encode('héllo').buffer as ArrayBuffer, signatures: sig, secrets: 's' })).toMatchObject({ valid: true });
  });

  it('supports key rotation and multiple signatures', async () => {
    const sigNew = await sign(body, 'new');
    expect(await verifySignature({ payload: body, signatures: sigNew, secrets: ['old', 'new'] })).toEqual({ valid: true, keyIndex: 1 });
    expect(await verifySignature({ payload: body, signatures: ['garbage', sigNew], secrets: 'new' })).toEqual({ valid: true, keyIndex: 0 });
    expect(await verifySignature({ payload: body, signatures: sigNew, secrets: ['', 'new'] })).toEqual({ valid: true, keyIndex: 1 });
  });

  it('timestamp tolerance boundaries', async () => {
    const t = 1_700_000_000;
    const signedContent = (b: Uint8Array, ts?: number) => concatBytes(`${ts}.`, b);
    const sig = await sign(concatBytes(`${t}.`, body), 's');
    const at = (offset: number) => verifySignature({ payload: body, signatures: sig, secrets: 's', timestamp: t, signedContent, toleranceSeconds: 300, now: (t + offset) * 1000 });
    expect((await at(300)).valid).toBe(true);
    expect((await at(-300)).valid).toBe(true);
    expect(await at(301)).toMatchObject({ reason: 'expired' });
    expect(await at(-301)).toMatchObject({ reason: 'expired' });
    expect(await verifySignature({ payload: body, signatures: sig, secrets: 's', timestamp: '17e8', signedContent })).toMatchObject({ reason: 'malformed' });
    // a forged fresh timestamp does not validate the old signature
    expect(await verifySignature({ payload: body, signatures: sig, secrets: 's', timestamp: t + 1000, signedContent, now: (t + 1000) * 1000 })).toMatchObject({ reason: 'invalid' });
  });

  it('replay cache rejects repeated ids within the window', async () => {
    const cache = createMemoryReplayCache({ ttlMs: 1000, maxEntries: 2 });
    const sig = await sign(body, 's');
    const v = (id: string, now: number) => verifySignature({ payload: body, signatures: sig, secrets: 's', messageId: id, replayCache: cache, now });
    expect((await v('a', 0)).valid).toBe(true);
    expect(await v('a', 500)).toMatchObject({ reason: 'replayed' });
    expect((await v('a', 1500)).valid).toBe(true);
    await v('b', 1600);
    await v('c', 1700);
    expect(cache.size).toBe(2);
  });

  it('never includes secrets or payload in outcomes', async () => {
    const out = await verifySignature({ payload: body, signatures: 'aa'.repeat(32), secrets: 'super-secret-key' });
    expect(JSON.stringify(out)).not.toMatch(/super-secret|ping/);
  });
});

describe('adapters', () => {
  it('Stripe-style header', async () => {
    const t = 1_700_000_000;
    const v1 = await sign(concatBytes(`${t}.`, body), 'whsec_test');
    const headers = { 'stripe-signature': `t=${t},v1=${'0'.repeat(64)},v1=${v1}` };
    expect(await verifyStripe(body, headers, 'whsec_test', { now: t * 1000 })).toEqual({ valid: true, keyIndex: 0 });
    expect(await verifyStripe(body, headers, 'whsec_test', { now: (t + 301) * 1000 })).toMatchObject({ reason: 'expired' });
    expect(await verifyStripe(body, { 'stripe-signature': 'v1=abc' }, 'x')).toMatchObject({ reason: 'malformed' });
  });

  it('missing headers are malformed', async () => {
    expect(await verifyGitHub(body, {}, 's')).toMatchObject({ reason: 'malformed' });
    expect(await verifyStandardWebhook(body, {}, 'whsec_AAAA')).toMatchObject({ reason: 'malformed' });
  });

  it('encode/decode helpers', () => {
    const b = Uint8Array.from([0, 255, 16]);
    expect(decodeSignature(encodeSignature(b, 'base64url'), 'base64url')).toEqual(b);
    expect(decodeSignature('abc', 'hex')).toBeUndefined();
    expect(decodeSignature('***', 'base64')).toBeUndefined();
  });
});

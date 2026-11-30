# @winplaybox/webhook-signature-kit

[![CI](https://github.com/winplaybox-npm/webhook-signature-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/winplaybox-npm/webhook-signature-kit/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@winplaybox/webhook-signature-kit.svg)](https://www.npmjs.com/package/@winplaybox/webhook-signature-kit)

Provider-neutral HMAC webhook signature verification. Verifies the **exact raw body bytes**, supports key rotation, timestamp tolerance and replay protection, and returns typed outcomes. Built on Web Crypto (`crypto.subtle.verify`, constant-time), so it runs in Node 20+, Deno, Bun, Cloudflare Workers and browsers. Zero dependencies.

## Install

```sh
npm install @winplaybox/webhook-signature-kit
```

## Usage

```ts
import { verifySignature } from '@winplaybox/webhook-signature-kit';

const outcome = await verifySignature({
  payload: rawBody,                    // Uint8Array/Buffer of the exact request body
  signatures: req.headers['x-signature'],
  secrets: [process.env.WEBHOOK_SECRET_NEW!, process.env.WEBHOOK_SECRET_OLD!], // rotation
  algorithm: 'sha256',                 // sha1 | sha256 | sha384 | sha512
  encoding: 'hex',                     // hex | base64 | base64url
  prefix: 'sha256=',                   // optional
});

if (!outcome.valid) return res.status(400).end(); // outcome.reason: invalid | expired | malformed | replayed | no-secret | unsupported-algorithm
```

With a signed timestamp (`${t}.${body}`) and replay cache:

```ts
import { concatBytes, createMemoryReplayCache, verifySignature } from '@winplaybox/webhook-signature-kit';
const replayCache = createMemoryReplayCache({ ttlMs: 10 * 60_000 });

await verifySignature({
  payload: rawBody,
  signatures,
  secrets,
  timestamp: headerTimestamp,            // unix seconds
  toleranceSeconds: 300,                 // default 300, both directions
  signedContent: (body, t) => concatBytes(`${t}.`, body),
  messageId: headerId,
  replayCache,
});
```

The timestamp is only trusted after the signature has been verified over it. `createMemoryReplayCache` works per process; for multiple instances implement `ReplayCache` with a shared store (e.g. Redis `SET key 1 NX PX ttl`).

## Adapter examples

`@winplaybox/webhook-signature-kit/adapters` parses documented header formats. Check your provider's current documentation; these adapters are examples, not official SDKs.

```ts
import { verifyGitHub, verifyStandardWebhook, verifyStripe } from '@winplaybox/webhook-signature-kit/adapters';

await verifyGitHub(rawBody, req.headers, secret);                // X-Hub-Signature-256: sha256=<hex>
await verifyStripe(rawBody, req.headers, endpointSecret);        // Stripe-Signature: t=..,v1=..
await verifyStandardWebhook(rawBody, request.headers, 'whsec_...'); // webhook-id / -timestamp / -signature (Svix etc.)
```

Header objects can be Node `IncomingHttpHeaders` or a Fetch `Headers` instance.

## Getting the raw body

Signatures cover bytes, not parsed JSON. Re-serializing JSON changes whitespace and key order and breaks verification.

```ts
// Express
app.post('/webhook', express.raw({ type: '*/*' }), async (req, res) => { const rawBody: Buffer = req.body; /* ... */ });

// Fetch / Next.js route handlers / Workers
const rawBody = new Uint8Array(await request.arrayBuffer());
```

String payloads are rejected unless you pass `allowStringPayload: true`, to prevent accidental use of parsed or re-encoded bodies.

## Security notes

- Fails closed: missing headers, malformed signatures, wrong lengths, empty secrets and stale timestamps are all rejected.
- Outcomes never contain secrets, signatures or the payload.
- Use a timestamp tolerance and a replay cache for protocols that provide them; without a timestamp, a captured request can be replayed.
- Keep secrets out of logs, and rotate them by listing both the new and old secret until senders switch.
- Prefer SHA-256 or stronger; SHA-1 is supported only for legacy providers.
- HMAC verification proves the sender knows the secret. It does not validate the payload content.

## License

MIT

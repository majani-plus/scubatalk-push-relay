// Run: node --test relay/test  (Node 22.18+ strips TypeScript types)
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { bytesToB64url, textToB64url } from '../src/b64.ts';
import { apnsPayload, fcmMessage, handler as worker, Mailbox } from '../src/index.ts';
import { verifyVapid } from '../src/vapid.ts';

const kv = () => {
  const m = new Map<string, string>();
  return {
    get: async (k: string) => m.get(k) ?? null,
    put: async (k: string, v: string) => void m.set(k, v),
    delete: async (k: string) => void m.delete(k),
    m,
  };
};

async function vapid(aud: string, expSec: number) {
  const pair = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;
  const pub = bytesToB64url(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)));
  const input = `${textToB64url('{"typ":"JWT","alg":"ES256"}')}.${textToB64url(JSON.stringify({ aud, exp: expSec, sub: 'mailto:x@y' }))}`;
  const sig = bytesToB64url(
    new Uint8Array(
      await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, new TextEncoder().encode(input)),
    ),
  );
  return { pub, header: `vapid t=${input}.${sig}, k=${pub}` };
}

test('VAPID: accepts the site key, rejects others, wrong audience and expiry', async () => {
  const now = Date.now();
  const v = await vapid('https://push.scubatalk.app', Math.floor(now / 1000) + 3600);
  assert.equal(await verifyVapid(v.header, v.pub, 'https://push.scubatalk.app', now), null);
  assert.equal(await verifyVapid(v.header, 'other', 'https://push.scubatalk.app', now), 'unknown sender key');
  assert.equal(await verifyVapid(v.header, v.pub, 'https://evil.example', now), 'wrong audience');
  assert.equal(await verifyVapid(v.header, v.pub, 'https://push.scubatalk.app', now + 2 * 3600_000), 'expired');
  const tampered = v.header.replace(/\.([^.,]+), k=/, '.AAAA$1, k=');
  assert.equal(await verifyVapid(tampered, v.pub, 'https://push.scubatalk.app', now), 'bad signature');
  assert.equal(await verifyVapid(null, v.pub, 'x', now), 'missing Authorization');
});

test('register, manage key, unknown device returns 410 to the site', async () => {
  const DEVICES = kv();
  const v = await vapid('https://relay.test', Math.floor(Date.now() / 1000) + 600);
  const env = { DEVICES, SCUBABOARD_VAPID_KEY: v.pub } as never;
  const r = await worker.fetch(
    new Request('https://relay.test/register', {
      method: 'POST',
      body: JSON.stringify({ platform: 'ios', token: 'abc' }),
    }),
    env,
  );
  assert.equal(r.status, 201);
  const { id, manageKey, endpoint } = (await r.json()) as { id: string; manageKey: string; endpoint: string };
  assert.equal(endpoint, `https://relay.test/wp/${id}`);
  assert.ok(!DEVICES.m.get(id)!.includes(manageKey), 'manage key is stored hashed');
  const bad = await worker.fetch(
    new Request(`https://relay.test/register/${id}`, { method: 'DELETE', headers: { 'x-manage-key': 'nope' } }),
    env,
  );
  assert.equal(bad.status, 403);
  const del = await worker.fetch(
    new Request(`https://relay.test/register/${id}`, { method: 'DELETE', headers: { 'x-manage-key': manageKey } }),
    env,
  );
  assert.equal(del.status, 204);
  const push = await worker.fetch(
    new Request(`https://relay.test/wp/${id}`, {
      method: 'POST',
      headers: { authorization: v.header, 'content-encoding': 'aes128gcm' },
      body: new Uint8Array(10),
    }),
    env,
  );
  assert.equal(push.status, 410);
  const unsigned = await worker.fetch(
    new Request(`https://relay.test/wp/${id}`, { method: 'POST', body: new Uint8Array(10) }),
    env,
  );
  assert.equal(unsigned.status, 401);
});

test('payload shapes: iOS alert with mutable-content; Android data; fetch fallback when too large', () => {
  assert.equal(apnsPayload('Zm9v').aps['mutable-content'], 1);
  assert.equal((apnsPayload('Zm9v') as { wp?: string }).wp, 'Zm9v');
  assert.equal('wp' in apnsPayload(undefined), false);
  assert.deepEqual(fcmMessage('t', undefined).message.data, { fetch: '1' });
  assert.deepEqual(fcmMessage('t', undefined, 'https://r/blob/a/b').message.data, { fetch: '1', blob: 'https://r/blob/a/b' });
  assert.equal((apnsPayload(undefined, 'https://r/blob/a/b') as { blob?: string }).blob, 'https://r/blob/a/b');
});

test('rate limits: registrations per IP and pushes per device are refused with 429', async () => {
  const DEVICES = kv();
  const no = { limit: async () => ({ success: false }) };
  const v = await vapid('https://relay.test', Math.floor(Date.now() / 1000) + 600);
  const env = { DEVICES, SCUBABOARD_VAPID_KEY: v.pub, REGISTER_LIMIT: no, PUSH_LIMIT: no } as never;
  const r = await worker.fetch(
    new Request('https://relay.test/register', {
      method: 'POST',
      body: JSON.stringify({ platform: 'ios', token: 'abc' }),
    }),
    env,
  );
  assert.equal(r.status, 429);
  assert.equal(DEVICES.m.size, 0, 'nothing written');
  const p = await worker.fetch(
    new Request('https://relay.test/wp/x', {
      method: 'POST',
      headers: { authorization: v.header, 'content-encoding': 'aes128gcm' },
      body: new Uint8Array(10),
    }),
    env,
  );
  assert.equal(p.status, 429);
  const big = await worker.fetch(
    new Request('https://relay.test/register', { method: 'POST', headers: { 'content-length': '9000' }, body: 'x' }),
    env,
  );
  assert.equal(big.status, 413);
});

test('body cap counts real bytes, not Content-Length', async () => {
  const { readCapped } = await import('../src/index.ts');
  const lying = new Request('https://relay.test/x', {
    method: 'POST',
    headers: { 'content-length': '10' },
    body: new Uint8Array(9000),
  });
  await assert.rejects(readCapped(lying));
  const ok = new Request('https://relay.test/x', { method: 'POST', body: new Uint8Array(100) });
  assert.equal((await readCapped(ok)).byteLength, 100);
});

test('mailbox: keeps an encrypted push once, for known devices only', async () => {
  const store = new Map<string, unknown>();
  let alarm = 0;
  const state = {
    storage: {
      put: async (k: string, v: unknown) => void store.set(k, v),
      get: async (k: string) => store.get(k),
      delete: async (k: string) => store.delete(k),
      setAlarm: async (t: number) => void (alarm = t),
      deleteAll: async () => store.clear(),
    },
  };
  const box = new Mailbox(state as never);
  const key = 'k'.repeat(22);
  assert.equal((await box.fetch(new Request(`https://mailbox/${key}`, { method: 'PUT', body: new Uint8Array([1, 2, 3]) }))).status, 204);
  assert.ok(alarm > Date.now(), 'expiry scheduled');
  // A real stub hands the Durable Object a Request.
  const stub = { fetch: (u: string, init?: RequestInit) => box.fetch(new Request(u, init)) };
  const MAILBOX = { idFromName: (n: string) => n, get: () => stub };
  const DEVICES = kv();
  DEVICES.m.set('dev', '{}');
  const env = { DEVICES, MAILBOX } as never;
  const unknown = await worker.fetch(new Request(`https://relay.test/blob/other/${key}`), env);
  assert.equal(unknown.status, 404);
  const first = await worker.fetch(new Request(`https://relay.test/blob/dev/${key}`), env);
  assert.deepEqual([...new Uint8Array(await first.arrayBuffer())], [1, 2, 3]);
  const again = await worker.fetch(new Request(`https://relay.test/blob/dev/${key}`), env);
  assert.equal(again.status, 404, 'one-time');
  assert.equal((await worker.fetch(new Request('https://relay.test/blob/dev/short'), env)).status, 404);
});

import * as Sentry from '@sentry/cloudflare';
import { bytesToB64, bytesToB64url } from './b64.ts';
import { es256Jwt, rs256Jwt } from './jwt.ts';
import { verifyVapid } from './vapid.ts';

/**
 * ScubaTalk push relay. ScubaBoard sends encrypted Web Push to /wp/<id>; the relay forwards the
 * ciphertext, unread, to APNs or FCM for that device. It stores only a push token per device.
 */
export interface Env {
  /** Error reports (optional). Errors only: no traces, bodies, headers, user info or device ids. */
  SENTRY_DSN?: string;
  /** Set by `bun run deploy` (the git sha), so source maps match. */
  SENTRY_RELEASE?: string;
  DEVICES: KVNamespace;
  /** Holds pushes too large to inline (still encrypted) until the device fetches them. */
  MAILBOX: DurableObjectNamespace;
  /** Free Workers rate limiting (no storage, no extra billing): registrations per IP, pushes per device. */
  REGISTER_LIMIT?: RateLimit;
  PUSH_LIMIT?: RateLimit;
  /** ScubaBoard's VAPID public key (base64url, from the site's `pushAppServerKey`). */
  SCUBABOARD_VAPID_KEY: string;
  APNS_KEY_P8: string;
  APNS_KEY_ID: string;
  APNS_TEAM_ID: string;
  APNS_TOPIC: string;
  /** "production" or "sandbox". */
  APNS_ENV?: string;
  FCM_PROJECT_ID: string;
  FCM_CLIENT_EMAIL: string;
  FCM_PRIVATE_KEY: string;
}

type Device = { platform: 'ios' | 'android'; token: string; manageHash: string };

/**
 * Push providers cap payloads at 4 KB; leave room for the envelope. ScubaBoard pads every push to
 * about 3 KB (web-push-php's default), so most pushes are larger: those wait in the device's Mailbox,
 * still encrypted, and the push carries a one-time URL the app fetches before decrypting.
 */
export const MAX_INLINE = 2800;
const MAX_BODY = 8192;
class TooLarge extends Error {}

/** Read at most `max` bytes of the body, counting what actually arrives (Content-Length can lie). */
export async function readCapped(req: Request, max = MAX_BODY): Promise<Uint8Array> {
  const reader = req.body?.getReader();
  if (!reader) return new Uint8Array();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) {
      await reader.cancel();
      throw new TooLarge();
    }
    chunks.push(value);
  }
  const out = new Uint8Array(size);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.byteLength;
  }
  return out;
}
const readJson = async <T>(req: Request): Promise<T | null> => {
  try {
    return JSON.parse(new TextDecoder().decode(await readCapped(req))) as T;
  } catch (e) {
    if (e instanceof TooLarge) throw e;
    return null;
  }
};

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const sha256 = async (s: string) =>
  bytesToB64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s))));
const randomId = (n = 16) => bytesToB64url(crypto.getRandomValues(new Uint8Array(n)));

/** The Worker. Exported unwrapped for the tests; the default export adds Sentry. */
export const handler = {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    const parts = url.pathname.split('/').filter(Boolean);
    // Cheapest rejection first: a declared oversize body. The real cap is enforced while reading.
    const length = Number(req.headers.get('content-length') ?? 0);
    if (!(length <= MAX_BODY)) return json({ error: 'too large' }, 413);
    try {
      if (parts[0] === 'register' && req.method === 'POST' && parts.length === 1) return await register(req, env, url);
      if (parts[0] === 'register' && parts.length === 2 && (req.method === 'PUT' || req.method === 'DELETE'))
        return await manage(req, env, parts[1]);
      if (parts[0] === 'wp' && parts.length === 2 && req.method === 'POST')
        return await receive(req, env, url, parts[1]);
      if (parts[0] === 'blob' && parts.length === 3 && req.method === 'GET') return await takeBlob(env, parts[1], parts[2]);
      return json({ error: 'not found' }, 404);
    } catch (e) {
      if (e instanceof TooLarge) return json({ error: 'too large' }, 413);
      Sentry.captureException(e);
      return json({ error: 'error' }, 500);
    }
  },
} satisfies ExportedHandler<Env>;

/** Device ids and mailbox keys in paths become `:id`, so reports can't be tied to a device. */
const scrubPath = (u?: string) => u?.replace(/[?#].*$/, '').replace(/\/(wp|register|blob)\/[^/]+(\/[^/]+)?/, '/$1/:id');

export default Sentry.withSentry(
  (env: Env) => ({
    dsn: env.SENTRY_DSN,
    release: env.SENTRY_RELEASE,
    enabled: !!env.SENTRY_DSN,
    tracesSampleRate: 0,
    dataCollection: { userInfo: false, cookies: false, httpHeaders: false, httpBodies: [], urlQueryParams: false },
    beforeSend(event) {
      delete event.user;
      if (event.request) event.request = { url: scrubPath(event.request.url), method: event.request.method };
      return event;
    },
    beforeBreadcrumb(b) {
      if (b.data?.url) b.data.url = scrubPath(String(b.data.url));
      return b;
    },
  }),
  handler,
);

/** App registers its push token; gets back the Web Push endpoint and a key to update or delete it. */
async function register(req: Request, env: Env, url: URL) {
  const ip = req.headers.get('cf-connecting-ip') ?? 'unknown';
  if (env.REGISTER_LIMIT && !(await env.REGISTER_LIMIT.limit({ key: ip })).success)
    return json({ error: 'slow down' }, 429);
  const body = await readJson<{ platform?: string; token?: string }>(req);
  if (!body || (body.platform !== 'ios' && body.platform !== 'android') || !body.token || body.token.length > 4096)
    return json({ error: 'platform and token required' }, 400);
  const id = randomId();
  const manageKey = randomId(24);
  const device: Device = { platform: body.platform, token: body.token, manageHash: await sha256(manageKey) };
  await env.DEVICES.put(id, JSON.stringify(device));
  return json({ id, manageKey, endpoint: `${url.origin}/wp/${id}` }, 201);
}

/** PUT: new push token. DELETE: forget the device (also works when the site unsubscribe failed). */
async function manage(req: Request, env: Env, id: string) {
  const ip = req.headers.get('cf-connecting-ip') ?? 'unknown';
  if (env.REGISTER_LIMIT && !(await env.REGISTER_LIMIT.limit({ key: ip })).success)
    return json({ error: 'slow down' }, 429);
  const raw = await env.DEVICES.get(id);
  if (!raw) return json({ error: 'unknown device' }, 404);
  const device = JSON.parse(raw) as Device;
  if ((await sha256(req.headers.get('x-manage-key') ?? '')) !== device.manageHash)
    return json({ error: 'forbidden' }, 403);
  if (req.method === 'DELETE') {
    await env.DEVICES.delete(id);
    return new Response(null, { status: 204 });
  }
  const body = await readJson<{ token?: string }>(req);
  if (!body?.token || typeof body.token !== 'string' || body.token.length > 4096)
    return json({ error: 'token required' }, 400);
  await env.DEVICES.put(id, JSON.stringify({ ...device, token: body.token }));
  return new Response(null, { status: 204 });
}

/** Web Push from ScubaBoard (RFC 8030 + 8291 + 8292). */
async function receive(req: Request, env: Env, url: URL, id: string) {
  const problem = await verifyVapid(req.headers.get('authorization'), env.SCUBABOARD_VAPID_KEY, url.origin);
  if (problem) return json({ error: problem }, 401);
  // A runaway sender (or a replayed request) can't hammer one device or the push services.
  if (env.PUSH_LIMIT && !(await env.PUSH_LIMIT.limit({ key: id })).success) return json({ error: 'slow down' }, 429);
  if (req.headers.get('content-encoding') !== 'aes128gcm') return json({ error: 'aes128gcm only' }, 415);
  const raw = await env.DEVICES.get(id);
  // 410 tells the site to drop the subscription.
  if (!raw) return new Response(null, { status: 410 });
  const device = JSON.parse(raw) as Device;
  const body = await readCapped(req, 4096);
  const wp = body.length <= MAX_INLINE ? bytesToB64(body) : undefined;
  let blob: string | undefined;
  if (!wp) {
    const key = randomId();
    await mailbox(env, id).fetch(`https://mailbox/${key}`, { method: 'PUT', body });
    blob = `${url.origin}/blob/${id}/${key}`;
  }
  const status =
    device.platform === 'ios'
      ? await sendApns(env, device.token, wp, blob)
      : await sendFcm(env, device.token, wp, blob);
  if (status === 'failed') Sentry.captureMessage(`${device.platform === 'ios' ? 'APNs' : 'FCM'} send failed`, 'warning');
  if (status === 'gone') {
    await env.DEVICES.delete(id);
    return new Response(null, { status: 410 });
  }
  return new Response(null, { status: status === 'ok' ? 201 : 502 });
}

type SendResult = 'ok' | 'gone' | 'failed';

let apnsJwt: { token: string; at: number } | undefined;
/**
 * iOS: an alert push with mutable-content, so the Notification Service Extension runs, decrypts `wp`
 * and replaces the placeholder text. Too large to inline: `blob`, a one-time URL to fetch the same bytes.
 */
export function apnsPayload(wp: string | undefined, blob?: string) {
  return {
    aps: { alert: { title: 'ScubaTalk', body: 'New activity on ScubaBoard' }, 'mutable-content': 1, sound: 'default' },
    ...(wp && { wp }),
    ...(blob && { blob }),
  };
}
async function sendApns(env: Env, token: string, wp?: string, blob?: string): Promise<SendResult> {
  if (!apnsJwt || Date.now() - apnsJwt.at > 50 * 60_000)
    apnsJwt = {
      token: await es256Jwt(
        { alg: 'ES256', kid: env.APNS_KEY_ID },
        { iss: env.APNS_TEAM_ID, iat: Math.floor(Date.now() / 1000) },
        env.APNS_KEY_P8,
      ),
      at: Date.now(),
    };
  const host = env.APNS_ENV === 'sandbox' ? 'api.sandbox.push.apple.com' : 'api.push.apple.com';
  const r = await fetch(`https://${host}/3/device/${token}`, {
    method: 'POST',
    headers: {
      authorization: `bearer ${apnsJwt.token}`,
      'apns-topic': env.APNS_TOPIC,
      'apns-push-type': 'alert',
      'apns-priority': '10',
    },
    body: JSON.stringify(apnsPayload(wp, blob)),
  });
  if (r.status === 410 || (r.status === 400 && (await r.text()).includes('BadDeviceToken'))) return 'gone';
  return r.ok ? 'ok' : 'failed';
}

let fcmToken: { token: string; exp: number } | undefined;
/**
 * Android: a high-priority data message; the app's service decrypts `wp` (or fetches `blob` first)
 * and posts the notification. `fetch: '1'` stays for builds before 10, which show a generic notice.
 */
export function fcmMessage(token: string, wp: string | undefined, blob?: string) {
  const data = wp ? { wp } : { fetch: '1', ...(blob && { blob }) };
  return { message: { token, data, android: { priority: 'HIGH' } } };
}
async function sendFcm(env: Env, token: string, wp?: string, blob?: string): Promise<SendResult> {
  if (!fcmToken || fcmToken.exp < Date.now() + 60_000) {
    const now = Math.floor(Date.now() / 1000);
    const assertion = await rs256Jwt(
      { alg: 'RS256', typ: 'JWT' },
      {
        iss: env.FCM_CLIENT_EMAIL,
        scope: 'https://www.googleapis.com/auth/firebase.messaging',
        aud: 'https://oauth2.googleapis.com/token',
        iat: now,
        exp: now + 3600,
      },
      env.FCM_PRIVATE_KEY,
    );
    const r = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion }),
    });
    const t = (await r.json()) as { access_token: string; expires_in: number };
    fcmToken = { token: t.access_token, exp: Date.now() + t.expires_in * 1000 };
  }
  const r = await fetch(`https://fcm.googleapis.com/v1/projects/${env.FCM_PROJECT_ID}/messages:send`, {
    method: 'POST',
    headers: { authorization: `Bearer ${fcmToken.token}`, 'content-type': 'application/json' },
    body: JSON.stringify(fcmMessage(token, wp, blob)),
  });
  if (r.status === 404 || (r.status === 400 && (await r.text()).includes('UNREGISTERED'))) return 'gone';
  return r.ok ? 'ok' : 'failed';
}

/** The app fetches a push that was too large to inline. Unknown devices never reach a Durable Object. */
async function takeBlob(env: Env, id: string, key: string) {
  if (!/^[\w-]{16,64}$/.test(key)) return json({ error: 'not found' }, 404);
  if (env.PUSH_LIMIT && !(await env.PUSH_LIMIT.limit({ key: id })).success) return json({ error: 'slow down' }, 429);
  if (!(await env.DEVICES.get(id))) return json({ error: 'not found' }, 404);
  return mailbox(env, id).fetch(`https://mailbox/${key}`);
}

const mailbox = (env: Env, device: string) => env.MAILBOX.get(env.MAILBOX.idFromName(device));

/**
 * One per device. PUT /<key> keeps an encrypted push; GET /<key> returns it once and forgets it.
 * Anything not fetched is dropped 15 minutes after the last push (the relay can't read it anyway).
 */
export class Mailbox {
  private state: DurableObjectState;
  constructor(state: DurableObjectState) {
    this.state = state;
  }

  async fetch(req: Request): Promise<Response> {
    const key = new URL(req.url).pathname.slice(1);
    if (!/^[\w-]{16,64}$/.test(key)) return new Response(null, { status: 404 });
    const store = this.state.storage;
    if (req.method === 'PUT') {
      await store.put(key, new Uint8Array(await req.arrayBuffer()));
      await store.setAlarm(Date.now() + 15 * 60_000);
      return new Response(null, { status: 204 });
    }
    const bytes = await store.get<Uint8Array>(key);
    if (!bytes) return new Response(null, { status: 404 });
    await store.delete(key);
    return new Response(bytes, { headers: { 'content-type': 'application/octet-stream', 'cache-control': 'no-store' } });
  }

  async alarm() {
    await this.state.storage.deleteAll();
  }
}

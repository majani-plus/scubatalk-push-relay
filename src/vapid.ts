import { b64urlToBytes } from './b64.ts';

/**
 * Verify a Web Push request's VAPID header (RFC 8292): `vapid t=<JWT>, k=<public key>`.
 * The key must be ScubaBoard's (so only the site can push through this relay), the JWT must be
 * signed by it (ES256), unexpired, and addressed to this relay's origin.
 */
export async function verifyVapid(
  header: string | null,
  expectedKey: string,
  audience: string,
  now = Date.now(),
): Promise<string | null> {
  if (!header) return 'missing Authorization';
  const m = header.match(/^vapid\s+(.+)$/i);
  if (!m) return 'not a VAPID header';
  const parts = Object.fromEntries(
    m[1].split(',').map((p) => {
      const i = p.indexOf('=');
      return [p.slice(0, i).trim(), p.slice(i + 1).trim()];
    }),
  );
  const { t, k } = parts as { t?: string; k?: string };
  if (!t || !k) return 'incomplete VAPID header';
  if (k !== expectedKey) return 'unknown sender key';
  const [h, p, sig] = t.split('.');
  if (!h || !p || !sig) return 'malformed JWT';
  let claims: { aud?: string; exp?: number };
  try {
    claims = JSON.parse(new TextDecoder().decode(b64urlToBytes(p)));
  } catch {
    return 'malformed JWT claims';
  }
  if (claims.aud !== audience) return 'wrong audience';
  if (!claims.exp || claims.exp * 1000 < now) return 'expired';
  if (claims.exp * 1000 > now + 25 * 3600 * 1000) return 'expiry too far ahead';
  const key = await crypto.subtle.importKey('raw', b64urlToBytes(k), { name: 'ECDSA', namedCurve: 'P-256' }, false, [
    'verify',
  ]);
  const ok = await crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    b64urlToBytes(sig),
    new TextEncoder().encode(`${h}.${p}`),
  );
  return ok ? null : 'bad signature';
}

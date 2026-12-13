import { b64urlToBytes, bytesToB64url, textToB64url } from './b64.ts';

const pemToDer = (pem: string) =>
  b64urlToBytes(
    pem
      .replace(/-----[^-]+-----/g, '')
      .replace(/\s+/g, '')
      .replace(/\+/g, '-')
      .replace(/\//g, '_'),
  );

/** ES256 JWT for APNs token auth (.p8 key). */
export async function es256Jwt(header: object, claims: object, pkcs8Pem: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'pkcs8',
    pemToDer(pkcs8Pem),
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  );
  const input = `${textToB64url(JSON.stringify(header))}.${textToB64url(JSON.stringify(claims))}`;
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, new TextEncoder().encode(input));
  return `${input}.${bytesToB64url(new Uint8Array(sig))}`;
}

/** RS256 JWT for a Google service account (FCM HTTP v1 OAuth). */
export async function rs256Jwt(header: object, claims: object, pkcs8Pem: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'pkcs8',
    pemToDer(pkcs8Pem),
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const input = `${textToB64url(JSON.stringify(header))}.${textToB64url(JSON.stringify(claims))}`;
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(input));
  return `${input}.${bytesToB64url(new Uint8Array(sig))}`;
}

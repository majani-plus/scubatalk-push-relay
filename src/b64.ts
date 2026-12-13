export const b64urlToBytes = (s: string): Uint8Array => {
  const b = atob(
    s
      .replace(/-/g, '+')
      .replace(/_/g, '/')
      .padEnd(Math.ceil(s.length / 4) * 4, '='),
  );
  return Uint8Array.from(b, (c) => c.charCodeAt(0));
};

export const bytesToB64 = (u: Uint8Array): string => {
  let s = '';
  for (const x of u) s += String.fromCharCode(x);
  return btoa(s);
};

export const bytesToB64url = (u: Uint8Array): string =>
  bytesToB64(u).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

export const textToB64url = (s: string) => bytesToB64url(new TextEncoder().encode(s));

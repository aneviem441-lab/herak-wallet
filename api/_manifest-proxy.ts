/**
 * Herak Wallet — server-side dApp manifest fetch guard (used by /api/manifest).
 * Many dApp manifests are served without CORS headers, so a browser wallet cannot
 * fetch them directly. This module validates the target URL and blocks SSRF to
 * private / loopback / link-local / reserved addresses.
 */
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';

export const MAX_MANIFEST_BYTES = 100 * 1024;
export const FETCH_TIMEOUT_MS = 8000;
export const MAX_REDIRECTS = 3;

export class ManifestProxyError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

function ipv4ToInt(ip: string): number {
  return ip.split('.').reduce((acc, o) => (acc << 8) + Number(o), 0) >>> 0;
}

function inV4Range(ip: string, cidr: string, bits: number): boolean {
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(cidr) & mask);
}

const BLOCKED_V4: Array<[string, number]> = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
];

/** Expand an IPv6 address into 8 hextets. */
function expandV6(ip: string): number[] | null {
  let s = ip.toLowerCase();
  const zone = s.indexOf('%');
  if (zone !== -1) s = s.slice(0, zone);
  // embedded IPv4 tail, e.g. ::ffff:127.0.0.1
  const lastColon = s.lastIndexOf(':');
  const tail = s.slice(lastColon + 1);
  if (tail.includes('.')) {
    if (isIP(tail) !== 4) return null;
    const n = ipv4ToInt(tail);
    s = s.slice(0, lastColon + 1) + ((n >>> 16) & 0xffff).toString(16) + ':' + (n & 0xffff).toString(16);
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const rest = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  let parts: string[];
  if (halves.length === 2) {
    const fill = 8 - head.length - rest.length;
    if (fill < 0) return null;
    parts = [...head, ...Array(fill).fill('0'), ...rest];
  } else {
    parts = head;
  }
  if (parts.length !== 8) return null;
  const out = parts.map((p) => parseInt(p || '0', 16));
  return out.some((n) => Number.isNaN(n) || n < 0 || n > 0xffff) ? null : out;
}

export function isBlockedIp(ip: string): boolean {
  const fam = isIP(ip);
  if (fam === 4) return BLOCKED_V4.some(([c, b]) => inV4Range(ip, c, b));
  if (fam === 6) {
    const h = expandV6(ip);
    if (!h) return true;
    const v4 = (a: number, b: number) => `${a >> 8}.${a & 0xff}.${b >> 8}.${b & 0xff}`;
    // IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible (::a.b.c.d)
    if (h.slice(0, 5).every((x) => x === 0) && (h[5] === 0xffff || h[5] === 0)) {
      if (h[5] === 0 && h[6] === 0 && h[7] <= 1) return true; // :: and ::1
      return isBlockedIp(v4(h[6], h[7]));
    }
    // NAT64 well-known prefix 64:ff9b::/96
    if (h[0] === 0x64 && h[1] === 0xff9b && h.slice(2, 6).every((x) => x === 0)) {
      return isBlockedIp(v4(h[6], h[7]));
    }
    // 6to4 2002::/16 embeds an IPv4
    if (h[0] === 0x2002) return isBlockedIp(v4(h[1], h[2]));
    if ((h[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 unique local
    if ((h[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link local
    if ((h[0] & 0xff00) === 0xff00) return true; // ff00::/8 multicast
    if (h[0] === 0x2001 && h[1] === 0x0db8) return true; // documentation
    return false;
  }
  return true;
}

const BLOCKED_HOST_SUFFIXES = ['.localhost', '.local', '.internal', '.lan', '.home', '.arpa'];

/** Parse and statically validate a manifest URL (no DNS). Throws ManifestProxyError. */
export function parseManifestUrl(raw: unknown): URL {
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new ManifestProxyError(400, 'Missing url parameter');
  }
  if (raw.length > 2048) throw new ManifestProxyError(400, 'URL too long');
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new ManifestProxyError(400, 'Invalid url');
  }
  if (u.protocol !== 'https:') throw new ManifestProxyError(400, 'Only https URLs are allowed');
  if (u.username || u.password) throw new ManifestProxyError(400, 'URLs with credentials are not allowed');
  if (u.port && u.port !== '443') throw new ManifestProxyError(400, 'Only port 443 is allowed');
  const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase().replace(/\.$/, '');
  if (!host) throw new ManifestProxyError(400, 'Missing host');
  if (host === 'localhost' || BLOCKED_HOST_SUFFIXES.some((s) => host.endsWith(s))) {
    throw new ManifestProxyError(403, 'Host is not allowed');
  }
  if (isIP(host)) {
    if (isBlockedIp(host)) throw new ManifestProxyError(403, 'Private or reserved IP is not allowed');
  } else if (!host.includes('.')) {
    throw new ManifestProxyError(403, 'Host is not allowed');
  }
  return u;
}

export type Resolver = (host: string) => Promise<string[]>;

const defaultResolver: Resolver = async (host) =>
  (await lookup(host, { all: true, verbatim: true })).map((a) => a.address);

/** Resolve the host and reject if any resolved address is private/reserved. */
export async function assertPublicHost(u: URL, resolver: Resolver = defaultResolver): Promise<void> {
  const host = u.hostname.replace(/^\[|\]$/g, '');
  if (isIP(host)) {
    if (isBlockedIp(host)) throw new ManifestProxyError(403, 'Private or reserved IP is not allowed');
    return;
  }
  let addrs: string[];
  try {
    addrs = await resolver(host);
  } catch {
    throw new ManifestProxyError(502, 'Could not resolve manifest host');
  }
  if (!addrs.length) throw new ManifestProxyError(502, 'Could not resolve manifest host');
  if (addrs.some((a) => isBlockedIp(a))) {
    throw new ManifestProxyError(403, 'Manifest host resolves to a private or reserved IP');
  }
}

export interface ManifestFetchResult {
  status: number;
  body: unknown;
}

/**
 * Fetch a manifest server-side with validation, manual redirect checks,
 * timeout and size limit. Returns the parsed JSON.
 */
export async function fetchManifestServerSide(
  rawUrl: unknown,
  opts: { fetchImpl?: typeof fetch; resolver?: Resolver } = {},
): Promise<unknown> {
  const fetchImpl = opts.fetchImpl ?? fetch;
  let current = parseManifestUrl(rawUrl);
  const deadline = Date.now() + FETCH_TIMEOUT_MS;

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    await assertPublicHost(current, opts.resolver);
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw new ManifestProxyError(504, 'Manifest fetch timed out');
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), remaining);
    try {
      let res: Response;
      try {
        res = await fetchImpl(current.toString(), {
          redirect: 'manual',
          signal: ctrl.signal,
          headers: { accept: 'application/json, */*;q=0.5', 'user-agent': 'herak-wallet-manifest-proxy' },
        });
      } catch (e) {
        if (ctrl.signal.aborted) throw new ManifestProxyError(504, 'Manifest fetch timed out');
        throw new ManifestProxyError(502, 'Failed to fetch app manifest');
      }

      if ([301, 302, 303, 307, 308].includes(res.status)) {
        const loc = res.headers.get('location');
        if (!loc) throw new ManifestProxyError(502, 'Redirect without Location');
        let next: string;
        try {
          next = new URL(loc, current).toString();
        } catch {
          throw new ManifestProxyError(502, 'Invalid redirect');
        }
        current = parseManifestUrl(next);
        continue;
      }

      if (!res.ok) throw new ManifestProxyError(502, `App manifest returned HTTP ${res.status}`);

      const declared = Number(res.headers.get('content-length') || '0');
      if (declared > MAX_MANIFEST_BYTES) throw new ManifestProxyError(502, 'Manifest too large');

      const chunks: Uint8Array[] = [];
      let total = 0;
      if (res.body) {
        const reader = res.body.getReader();
        for (;;) {
          let r: ReadableStreamReadResult<Uint8Array>;
          try {
            r = await reader.read();
          } catch {
            if (ctrl.signal.aborted) throw new ManifestProxyError(504, 'Manifest fetch timed out');
            throw new ManifestProxyError(502, 'Failed to read app manifest');
          }
          if (r.done) break;
          total += r.value.byteLength;
          if (total > MAX_MANIFEST_BYTES) {
            try { await reader.cancel(); } catch { /* ignore */ }
            throw new ManifestProxyError(502, 'Manifest too large');
          }
          chunks.push(r.value);
        }
      }
      const text = Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8');
      try {
        const json = JSON.parse(text);
        if (!json || typeof json !== 'object' || Array.isArray(json)) {
          throw new ManifestProxyError(502, 'App manifest is not a JSON object');
        }
        return json;
      } catch (e) {
        if (e instanceof ManifestProxyError) throw e;
        throw new ManifestProxyError(502, 'App manifest is not valid JSON');
      }
    } finally {
      clearTimeout(timer);
    }
  }
  throw new ManifestProxyError(502, 'Too many redirects');
}

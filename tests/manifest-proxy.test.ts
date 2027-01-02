import { describe, it, expect, vi, afterEach } from 'vitest';
import {
  parseManifestUrl,
  isBlockedIp,
  assertPublicHost,
  fetchManifestServerSide,
  ManifestProxyError,
} from '../api/_manifest-proxy';
import handler from '../api/manifest';
import { fetchAndValidateManifest } from '../src/tonconnect-protocol';

const STAND = {
  url: 'https://stand.ton-connect.io/',
  name: 'TON Connect Test Stand',
  iconUrl: 'https://stand.ton-connect.io/apple-touch-icon.png',
};

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('manifest proxy URL guard', () => {
  it('accepts public https URLs', () => {
    expect(parseManifestUrl('https://stand.ton-connect.io/tonconnect-manifest.json').host).toBe('stand.ton-connect.io');
  });

  it.each([
    ['http://example.com/m.json', 400],
    ['file:///etc/passwd', 400],
    ['ftp://example.com/x', 400],
    ['not a url', 400],
    ['https://user:pw@example.com/m.json', 400],
    ['https://example.com:8443/m.json', 400],
    ['https://localhost/m.json', 403],
    ['https://foo.localhost/m.json', 403],
    ['https://db.internal/m.json', 403],
    ['https://intranet/m.json', 403],
    ['https://127.0.0.1/m.json', 403],
    ['https://10.1.2.3/m.json', 403],
    ['https://172.16.0.1/m.json', 403],
    ['https://192.168.1.1/m.json', 403],
    ['https://169.254.169.254/latest/meta-data', 403],
    ['https://100.64.0.1/m.json', 403],
    ['https://0.0.0.0/m.json', 403],
    ['https://[::1]/m.json', 403],
    ['https://[fd00::1]/m.json', 403],
    ['https://[fe80::1]/m.json', 403],
    ['https://[::ffff:127.0.0.1]/m.json', 403],
  ])('rejects %s with %i', (url, status) => {
    try {
      parseManifestUrl(url);
      throw new Error('should have thrown');
    } catch (e) {
      expect(e).toBeInstanceOf(ManifestProxyError);
      expect((e as ManifestProxyError).status).toBe(status);
    }
  });

  it('rejects missing url', () => {
    expect(() => parseManifestUrl(undefined)).toThrow(ManifestProxyError);
  });

  it('classifies public and private IPs', () => {
    expect(isBlockedIp('8.8.8.8')).toBe(false);
    expect(isBlockedIp('2606:4700::1111')).toBe(false);
    expect(isBlockedIp('127.0.0.2')).toBe(true);
    expect(isBlockedIp('::ffff:10.0.0.1')).toBe(true);
    expect(isBlockedIp('64:ff9b::7f00:1')).toBe(true);
  });

  it('rejects hosts that resolve to private addresses (DNS rebinding / internal names)', async () => {
    await expect(
      assertPublicHost(new URL('https://evil.example.com/'), async () => ['10.0.0.5']),
    ).rejects.toMatchObject({ status: 403 });
    await expect(
      assertPublicHost(new URL('https://ok.example.com/'), async () => ['93.184.216.34']),
    ).resolves.toBeUndefined();
  });
});

describe('manifest proxy fetch', () => {
  const publicResolver = async () => ['93.184.216.34'];

  it('returns parsed JSON', async () => {
    const fetchImpl = vi.fn(async () => new Response(JSON.stringify(STAND), { status: 200 }));
    const out = await fetchManifestServerSide('https://stand.ton-connect.io/tonconnect-manifest.json', {
      fetchImpl: fetchImpl as unknown as typeof fetch,
      resolver: publicResolver,
    });
    expect(out).toEqual(STAND);
  });

  it('follows redirects but re-validates the target', async () => {
    const fetchImpl = vi.fn(async (u: string) =>
      u.includes('redir')
        ? new Response(null, { status: 302, headers: { location: 'https://127.0.0.1/secret' } })
        : new Response(JSON.stringify(STAND)),
    );
    await expect(
      fetchManifestServerSide('https://redir.example.com/m.json', {
        fetchImpl: fetchImpl as unknown as typeof fetch,
        resolver: publicResolver,
      }),
    ).rejects.toMatchObject({ status: 403 });
  });

  it('enforces the ~100KB size limit', async () => {
    const big = JSON.stringify({ ...STAND, pad: 'x'.repeat(120 * 1024) });
    const fetchImpl = vi.fn(async () => new Response(big, { status: 200 }));
    await expect(
      fetchManifestServerSide('https://big.example.com/m.json', {
        fetchImpl: fetchImpl as unknown as typeof fetch,
        resolver: publicResolver,
      }),
    ).rejects.toMatchObject({ status: 502, message: 'Manifest too large' });
  });

  it('rejects non-JSON bodies', async () => {
    const fetchImpl = vi.fn(async () => new Response('<html>', { status: 200 }));
    await expect(
      fetchManifestServerSide('https://html.example.com/m.json', {
        fetchImpl: fetchImpl as unknown as typeof fetch,
        resolver: publicResolver,
      }),
    ).rejects.toMatchObject({ status: 502 });
  });
});

describe('/api/manifest handler', () => {
  function mockRes() {
    const headers: Record<string, string> = {};
    const r = {
      code: 0,
      body: undefined as unknown,
      headers,
      setHeader(k: string, v: string) { headers[k.toLowerCase()] = v; },
      status(c: number) { r.code = c; return r; },
      json(b: unknown) { r.body = b; },
      end() {},
    };
    return r;
  }

  it('rejects http URLs with 400 and CORS header', async () => {
    const res = mockRes();
    await handler({ method: 'GET', query: { url: 'http://example.com/m.json' } }, res);
    expect(res.code).toBe(400);
    expect(res.headers['access-control-allow-origin']).toBe('*');
  });

  it('rejects localhost with 403', async () => {
    const res = mockRes();
    await handler({ method: 'GET', query: { url: 'https://localhost/m.json' } }, res);
    expect(res.code).toBe(403);
  });

  it('rejects POST with 405', async () => {
    const res = mockRes();
    await handler({ method: 'POST', query: {} }, res);
    expect(res.code).toBe(405);
  });
});

describe('client fetchAndValidateManifest fallback', () => {
  const url = 'https://stand.ton-connect.io/tonconnect-manifest.json';

  it('uses direct fetch when it succeeds (no proxy call)', async () => {
    const f = vi.fn(async () => new Response(JSON.stringify(STAND), { status: 200 }));
    vi.stubGlobal('fetch', f);
    const { domain, manifest } = await fetchAndValidateManifest(url);
    expect(domain).toBe('stand.ton-connect.io');
    expect(manifest.name).toBe('TON Connect Test Stand');
    expect(f).toHaveBeenCalledTimes(1);
  });

  it('falls back to /api/manifest when direct fetch fails with CORS/network TypeError', async () => {
    const f = vi.fn(async (u: string) => {
      if (u === url) throw new TypeError('Failed to fetch');
      return new Response(JSON.stringify(STAND), { status: 200 });
    });
    vi.stubGlobal('fetch', f);
    const { domain } = await fetchAndValidateManifest(url);
    expect(domain).toBe('stand.ton-connect.io');
    expect(f).toHaveBeenCalledTimes(2);
    expect(f.mock.calls[1][0]).toBe('/api/manifest?url=' + encodeURIComponent(url));
  });

  it('reports "Failed to fetch app manifest" when both direct and proxy fail', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('Failed to fetch'); }));
    await expect(fetchAndValidateManifest(url)).rejects.toThrow('Failed to fetch app manifest');
  });

  it('does not proxy when the manifest is invalid JSON', async () => {
    const f = vi.fn(async () => new Response('nope', { status: 200 }));
    vi.stubGlobal('fetch', f);
    await expect(fetchAndValidateManifest(url)).rejects.toThrow('App manifest is not valid JSON');
    expect(f).toHaveBeenCalledTimes(1);
  });
});

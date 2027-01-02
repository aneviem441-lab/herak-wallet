/**
 * GET /api/manifest?url=<https manifest url>
 * Server-side proxy for dApp TON Connect manifests that lack CORS headers.
 */
import { fetchManifestServerSide, ManifestProxyError } from './_manifest-proxy.js';

interface Req {
  method?: string;
  query: Record<string, string | string[] | undefined>;
}
interface Res {
  setHeader(name: string, value: string): void;
  status(code: number): Res;
  json(body: unknown): void;
  end(): void;
}

export default async function handler(req: Req, res: Res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');

  if (req.method === 'OPTIONS') {
    res.status(204).end();
    return;
  }
  if (req.method && req.method !== 'GET') {
    res.status(405).json({ error: 'Method not allowed' });
    return;
  }
  const q = req.query?.url;
  const url = Array.isArray(q) ? q[0] : q;
  try {
    const manifest = await fetchManifestServerSide(url);
    res.status(200).json(manifest);
  } catch (e) {
    if (e instanceof ManifestProxyError) {
      res.status(e.status).json({ error: e.message });
    } else {
      res.status(500).json({ error: 'Manifest proxy error' });
    }
  }
}

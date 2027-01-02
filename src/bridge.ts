/**
 * Herak Wallet — TON Connect HTTP (SSE) Bridge client.
 * Implements spec/bridge.md § HTTP bridge using official @tonconnect/protocol SessionCrypto.
 * Default common bridge: https://connect.ton.org/bridge (per README.md & guides/wallet-guidelines.md).
 */
import { Base64, SessionCrypto, hexToByteArray } from '@tonconnect/protocol';
import { StoredSession } from './tonconnect-protocol';

export const DEFAULT_BRIDGE_URL = 'https://connect.ton.org/bridge';
export const DEFAULT_TTL_SECONDS = 300;

export interface IncomingRpcEnvelope {
  session: StoredSession;
  from: string;
  traceId?: string;
  rpc: {
    method: string;
    params: string[];
    id: string;
  };
}

export async function sendEncryptedBridgeMessage(params: {
  sessionCrypto: SessionCrypto;
  toPubHex: string;
  payload: unknown;
  bridgeUrl?: string;
  ttl?: number;
  topic?: string;
  traceId?: string | null;
}): Promise<void> {
  const {
    sessionCrypto,
    toPubHex,
    payload,
    bridgeUrl = DEFAULT_BRIDGE_URL,
    ttl = DEFAULT_TTL_SECONDS,
    topic,
    traceId,
  } = params;

  const plaintext = JSON.stringify(payload);
  const encrypted = sessionCrypto.encrypt(plaintext, hexToByteArray(toPubHex));
  const body = Base64.encode(encrypted);

  const query = new URLSearchParams({
    client_id: sessionCrypto.sessionId,
    to: toPubHex,
    ttl: String(ttl),
  });
  if (topic) query.set('topic', topic);
  if (traceId) query.set('trace_id', traceId);

  const res = await fetch(`${bridgeUrl}/message?${query.toString()}`, {
    method: 'POST',
    body,
  });
  if (!res.ok) {
    throw new Error(`Bridge POST /message failed with HTTP ${res.status}`);
  }
}

export class TonConnectBridgeClient {
  private sse: EventSource | null = null;
  private bridgeUrl: string;
  private lastEventId: string | null = null;

  constructor(bridgeUrl = DEFAULT_BRIDGE_URL, initialLastEventId: string | null = null) {
    this.bridgeUrl = bridgeUrl;
    this.lastEventId = initialLastEventId;
  }

  getLastEventId(): string | null {
    return this.lastEventId;
  }

  close(): void {
    if (this.sse) {
      this.sse.close();
      this.sse = null;
    }
  }

  subscribe(
    sessions: StoredSession[],
    onMessage: (env: IncomingRpcEnvelope) => void,
    onLastEventId?: (id: string) => void,
    onStatus?: (connected: boolean) => void,
  ): void {
    this.close();
    if (sessions.length === 0) {
      onStatus?.(false);
      return;
    }

    const clientIds = sessions.map((s) => s.id).join(',');
    const params = new URLSearchParams({ client_id: clientIds });
    if (this.lastEventId) {
      params.set('last_event_id', this.lastEventId);
    }

    const url = `${this.bridgeUrl}/events?${params.toString()}`;
    const source = new EventSource(url);
    this.sse = source;

    source.onopen = () => onStatus?.(true);
    source.onerror = () => onStatus?.(false);

    source.onmessage = (ev: MessageEvent) => {
      if (ev.lastEventId) {
        this.lastEventId = ev.lastEventId;
        onLastEventId?.(ev.lastEventId);
      }
      if (!ev.data || ev.data === 'heartbeat') return;
      try {
        const envelope = JSON.parse(ev.data) as { from?: string; message?: string; trace_id?: string };
        if (!envelope.from || !envelope.message) return;

        const fromHex = envelope.from.toLowerCase();
        const encryptedBytes = Base64.decode(envelope.message).toUint8Array();

        // Try matching sessions by dappClientId
        const candidates = sessions.filter((s) => s.dappClientId === fromHex);
        for (const session of candidates) {
          try {
            const sc = new SessionCrypto({
              publicKey: session.id,
              secretKey: session.secretKeyHex,
            });
            const plain = sc.decrypt(encryptedBytes, hexToByteArray(fromHex));
            const rpc = JSON.parse(plain) as { method: string; params: string[]; id: string };
            onMessage({ session, from: fromHex, traceId: envelope.trace_id, rpc });
            return;
          } catch {
            // Try next candidate session
          }
        }
      } catch (e) {
        console.error('Bridge SSE message parse error', e);
      }
    };
  }
}

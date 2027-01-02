/**
 * Herak Wallet — TON Connect v2 (2026.05.18) protocol parser, validator & message builders.
 * Implements spec/deeplinks.md, spec/manifest.md, spec/connect.md, spec/rpc.md,
 * and guides/wallet-guidelines.md without deviation.
 */
import { Address, Cell } from '@ton/core';
import {
  CONNECT_EVENT_ERROR_CODES,
  CONNECT_ITEM_ERROR_CODES,
  SEND_TRANSACTION_ERROR_CODES,
  SIGN_DATA_ERROR_CODES,
  DISCONNECT_ERROR_CODES,
} from '@tonconnect/protocol';
import {
  MAINNET_NETWORK_ID,
  OutgoingRawMessage,
  WalletAddressInfo,
  parseFlexibleAddress,
  parseFriendlyDestination,
} from './ton-wallet';
import {
  SignDataPayload,
  buildTonProofReply,
  isValidAppDomain,
} from './tonconnect-crypto';

export const APP_NAME = 'herak-wallet';
export const APP_VERSION = '2.0.0';
export const MAX_PROTOCOL_VERSION = 2;

export {
  CONNECT_EVENT_ERROR_CODES,
  CONNECT_ITEM_ERROR_CODES,
  SEND_TRANSACTION_ERROR_CODES,
  SIGN_DATA_ERROR_CODES,
  DISCONNECT_ERROR_CODES,
};

export interface ConnectRequestItem {
  name: string;
  payload?: string;
  network?: string;
}

export interface ConnectRequest {
  manifestUrl: string;
  items: ConnectRequestItem[];
}

export interface ParsedConnectUrl {
  version: number;
  dappClientId: string;
  connectRequest: ConnectRequest;
  ret: string | null;
  traceId: string | null;
}

export interface DAppManifest {
  url: string;
  name: string;
  iconUrl: string;
  termsOfUseUrl?: string;
  privacyPolicyUrl?: string;
}

export interface StoredSession {
  id: string;                 // wallet session public key hex (client_id)
  secretKeyHex: string;       // wallet session secret key hex
  dappClientId: string;       // dApp public key hex
  dappName: string;
  dappUrl: string;
  dappDomain: string;
  dappIconUrl: string;
  manifestUrl: string;
  walletAddressRaw: string;   // fixed for the lifetime of the session (spec/connect.md)
  walletVersion: 'v5r1' | 'v4r2';
  network: string;
  lastRpcId: string | null;
  lastEventId: number;
  createdAt: number;
}

export interface SendTransactionPayload {
  valid_until?: number;
  network?: string;
  from?: string;
  messages?: OutgoingRawMessage[];
  items?: unknown[];
}

export class ProtocolError extends Error {
  readonly code: number;
  constructor(code: number, message: string) {
    super(message);
    this.code = code;
  }
}

function decodeBase64UrlToUtf8(b64u: string): string {
  let s = b64u.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  return Buffer.from(s, 'base64').toString('utf8');
}

/**
 * Parse a TON Connect universal link (https://...?v=2&id=...&r=...)
 * or unified deeplink (tc://?v=2&id=...&r=...) per spec/deeplinks.md.
 */
export function parseConnectUrl(rawUrl: string): ParsedConnectUrl {
  let url: URL;
  try {
    url = new URL(rawUrl.trim());
  } catch {
    throw new ProtocolError(CONNECT_EVENT_ERROR_CODES.BAD_REQUEST_ERROR, 'Malformed connect URL');
  }

  const params = url.searchParams;
  const vRaw = params.get('v');
  if (vRaw !== '2') {
    throw new ProtocolError(
      CONNECT_EVENT_ERROR_CODES.BAD_REQUEST_ERROR,
      `Unsupported TON Connect version: ${vRaw ?? 'missing'}`,
    );
  }

  const dappClientId = params.get('id') || '';
  if (!/^[0-9a-fA-F]{64}$/.test(dappClientId)) {
    throw new ProtocolError(CONNECT_EVENT_ERROR_CODES.BAD_REQUEST_ERROR, 'Invalid dApp client_id');
  }

  const rawR = params.get('r');
  if (!rawR) {
    throw new ProtocolError(CONNECT_EVENT_ERROR_CODES.BAD_REQUEST_ERROR, 'Missing ConnectRequest (r)');
  }

  let parsedR: unknown;
  try {
    parsedR = JSON.parse(rawR);
  } catch {
    try {
      parsedR = JSON.parse(decodeURIComponent(rawR));
    } catch {
      try {
        parsedR = JSON.parse(decodeBase64UrlToUtf8(rawR));
      } catch {
        throw new ProtocolError(CONNECT_EVENT_ERROR_CODES.BAD_REQUEST_ERROR, 'Invalid ConnectRequest JSON');
      }
    }
  }

  if (!parsedR || typeof parsedR !== 'object') {
    throw new ProtocolError(CONNECT_EVENT_ERROR_CODES.BAD_REQUEST_ERROR, 'ConnectRequest must be an object');
  }

  const req = parsedR as ConnectRequest;
  if (!req.manifestUrl || typeof req.manifestUrl !== 'string') {
    throw new ProtocolError(CONNECT_EVENT_ERROR_CODES.BAD_REQUEST_ERROR, 'Missing manifestUrl');
  }
  if (!Array.isArray(req.items) || req.items.length === 0) {
    throw new ProtocolError(CONNECT_EVENT_ERROR_CODES.BAD_REQUEST_ERROR, 'ConnectRequest items must be non-empty');
  }

  const ret = params.get('ret');
  const traceId = params.get('trace_id');
  // Note: optional 'e' (EmbeddedRequest) is intentionally ignored because we do not advertise EmbeddedRequest.

  return {
    version: 2,
    dappClientId: dappClientId.toLowerCase(),
    connectRequest: req,
    ret,
    traceId,
  };
}

/**
 * Validate a fetched dApp manifest per spec/manifest.md and spec/connect.md domain-binding rules.
 * Returns { manifest, domain }.
 */
export function validateManifest(raw: unknown): { manifest: DAppManifest; domain: string } {
  if (!raw || typeof raw !== 'object') {
    throw new ProtocolError(CONNECT_EVENT_ERROR_CODES.MANIFEST_CONTENT_ERROR, 'Manifest must be a JSON object');
  }
  const m = raw as Record<string, unknown>;
  if (typeof m.url !== 'string' || !m.url.trim()) {
    throw new ProtocolError(CONNECT_EVENT_ERROR_CODES.MANIFEST_CONTENT_ERROR, 'Manifest missing url');
  }
  if (typeof m.name !== 'string' || !m.name.trim()) {
    throw new ProtocolError(CONNECT_EVENT_ERROR_CODES.MANIFEST_CONTENT_ERROR, 'Manifest missing name');
  }
  if (typeof m.iconUrl !== 'string' || !m.iconUrl.trim()) {
    throw new ProtocolError(CONNECT_EVENT_ERROR_CODES.MANIFEST_CONTENT_ERROR, 'Manifest missing iconUrl');
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(m.url);
  } catch {
    throw new ProtocolError(CONNECT_EVENT_ERROR_CODES.MANIFEST_CONTENT_ERROR, 'Manifest url is invalid');
  }

  const domain = parsedUrl.host;
  if (!isValidAppDomain(domain)) {
    throw new ProtocolError(
      CONNECT_EVENT_ERROR_CODES.MANIFEST_CONTENT_ERROR,
      `Manifest domain does not satisfy domain-binding rules: ${domain}`,
    );
  }

  return {
    manifest: {
      url: m.url,
      name: m.name,
      iconUrl: m.iconUrl,
      termsOfUseUrl: typeof m.termsOfUseUrl === 'string' ? m.termsOfUseUrl : undefined,
      privacyPolicyUrl: typeof m.privacyPolicyUrl === 'string' ? m.privacyPolicyUrl : undefined,
    },
    domain,
  };
}

/** Same-origin server-side proxy (api/manifest.ts) for manifests without CORS headers. */
export const MANIFEST_PROXY_PATH = '/api/manifest';

async function readManifestJson(res: Response): Promise<unknown> {
  if (!res.ok) {
    throw new ProtocolError(
      CONNECT_EVENT_ERROR_CODES.MANIFEST_NOT_FOUND_ERROR,
      `App manifest returned HTTP ${res.status}`,
    );
  }
  try {
    return await res.json();
  } catch {
    throw new ProtocolError(CONNECT_EVENT_ERROR_CODES.MANIFEST_CONTENT_ERROR, 'App manifest is not valid JSON');
  }
}

export async function fetchAndValidateManifest(
  manifestUrl: string,
): Promise<{ manifest: DAppManifest; domain: string }> {
  // 1) Try a direct browser fetch (works when the dApp sends CORS headers).
  let directError: ProtocolError | null = null;
  try {
    const res = await fetch(manifestUrl, { mode: 'cors' });
    return validateManifest(await readManifestJson(res));
  } catch (e) {
    // HTTP errors and invalid JSON are real manifest problems; only network/CORS
    // failures (TypeError) fall through to the proxy.
    if (e instanceof ProtocolError && !/^App manifest returned HTTP /.test(e.message)) throw e;
    if (e instanceof ProtocolError) directError = e;
  }

  // 2) Fall back to the same-origin proxy (dApp manifest without CORS, e.g. stand.ton-connect.io).
  let res: Response;
  try {
    res = await fetch(`${MANIFEST_PROXY_PATH}?url=${encodeURIComponent(manifestUrl)}`, { mode: 'cors' });
  } catch {
    throw directError ?? new ProtocolError(CONNECT_EVENT_ERROR_CODES.MANIFEST_NOT_FOUND_ERROR, 'Failed to fetch app manifest');
  }
  if (!res.ok) {
    throw directError ?? new ProtocolError(
      CONNECT_EVENT_ERROR_CODES.MANIFEST_NOT_FOUND_ERROR,
      'Failed to fetch app manifest',
    );
  }
  let json: unknown;
  try {
    json = await res.json();
  } catch {
    throw new ProtocolError(CONNECT_EVENT_ERROR_CODES.MANIFEST_CONTENT_ERROR, 'App manifest is not valid JSON');
  }
  return validateManifest(json);
}

export function buildDeviceInfo(maxMessages: number) {
  return {
    platform: 'browser' as const,
    appName: APP_NAME,
    appVersion: APP_VERSION,
    maxProtocolVersion: MAX_PROTOCOL_VERSION,
    features: [
      'SendTransaction' as const, // Deprecated string form, kept for backward compatibility.
      {
        name: 'SendTransaction',
        maxMessages,
        extraCurrencySupported: false,
      },
      {
        name: 'SignData',
        types: ['text', 'binary', 'cell'],
      },
    ],
  };
}

/**
 * Build ConnectEventSuccess for the requested items.
 * Handles ton_addr (with optional network check), ton_proof, and returns per-item 400 for unknown items.
 */
export function buildConnectEventSuccess(params: {
  eventId: number;
  connectRequest: ConnectRequest;
  walletInfo: WalletAddressInfo;
  secretKey: Uint8Array;
  domain: string;
  network?: string;
}) {
  const { eventId, connectRequest, walletInfo, secretKey, domain } = params;
  const network = params.network ?? MAINNET_NETWORK_ID;
  const replies: unknown[] = [];

  for (const item of connectRequest.items) {
    if (item.name === 'ton_addr') {
      if (item.network && item.network !== network) {
        throw new ProtocolError(
          CONNECT_EVENT_ERROR_CODES.BAD_REQUEST_ERROR,
          `Requested network ${item.network} does not match wallet network ${network}`,
        );
      }
      replies.push({
        name: 'ton_addr',
        address: walletInfo.raw,
        network,
        publicKey: walletInfo.publicKeyHex,
        walletStateInit: walletInfo.walletStateInitBase64,
      });
    } else if (item.name === 'ton_proof') {
      const proofReply = buildTonProofReply({
        address: walletInfo.address,
        secretKey,
        domain,
        payload: item.payload ?? '',
      });
      replies.push(proofReply);
    } else {
      replies.push({
        name: item.name,
        error: {
          code: CONNECT_ITEM_ERROR_CODES.METHOD_NOT_SUPPORTED,
          message: `Connect item "${item.name}" is not supported`,
        },
      });
    }
  }

  return {
    event: 'connect' as const,
    id: eventId,
    payload: {
      items: replies,
      device: buildDeviceInfo(walletInfo.maxMessages),
    },
  };
}

export function buildConnectEventError(eventId: number, code: number, message: string) {
  return {
    event: 'connect_error' as const,
    id: eventId,
    payload: { code, message },
  };
}

export function buildDisconnectEvent(eventId: number) {
  return {
    event: 'disconnect' as const,
    id: eventId,
    payload: {},
  };
}

export function buildDisconnectResponse(rpcId: string) {
  return {
    result: {},
    id: rpcId,
  };
}

/**
 * Validate monotonically increasing AppRequest.id per spec/rpc.md § AppRequest.
 */
export function checkAndAdvanceRpcId(session: StoredSession, rpcId: string): boolean {
  if (typeof rpcId !== 'string' || !/^\d+$/.test(rpcId)) {
    return false;
  }
  if (session.lastRpcId !== null) {
    if (BigInt(rpcId) <= BigInt(session.lastRpcId)) {
      return false;
    }
  }
  session.lastRpcId = rpcId;
  return true;
}

/**
 * Validate a `sendTransaction` payload strictly per spec/rpc.md § sendTransaction.
 */
export function validateSendTransactionPayload(
  rawParam: string,
  activeNetwork: string,
  activeAddress: Address,
  maxMessages: number,
  nowSec = Math.floor(Date.now() / 1000),
): SendTransactionPayload {
  let payload: SendTransactionPayload;
  try {
    payload = JSON.parse(rawParam);
  } catch {
    throw new ProtocolError(SEND_TRANSACTION_ERROR_CODES.BAD_REQUEST_ERROR, 'Malformed transaction JSON');
  }
  if (!payload || typeof payload !== 'object') {
    throw new ProtocolError(SEND_TRANSACTION_ERROR_CODES.BAD_REQUEST_ERROR, 'Transaction payload must be an object');
  }

  const hasMessages = Array.isArray(payload.messages);
  const hasItems = Array.isArray(payload.items);
  if (hasMessages === hasItems) {
    throw new ProtocolError(
      SEND_TRANSACTION_ERROR_CODES.BAD_REQUEST_ERROR,
      'Payload must contain exactly one of messages or items',
    );
  }
  if (hasItems) {
    throw new ProtocolError(
      SEND_TRANSACTION_ERROR_CODES.BAD_REQUEST_ERROR,
      'Structured items are not supported by this wallet',
    );
  }

  if (payload.valid_until !== undefined) {
    if (typeof payload.valid_until !== 'number' || !Number.isFinite(payload.valid_until)) {
      throw new ProtocolError(SEND_TRANSACTION_ERROR_CODES.BAD_REQUEST_ERROR, 'Invalid valid_until');
    }
    if (payload.valid_until < nowSec) {
      throw new ProtocolError(SEND_TRANSACTION_ERROR_CODES.BAD_REQUEST_ERROR, 'Transaction request has expired');
    }
  }

  if (payload.network !== undefined && payload.network !== activeNetwork) {
    throw new ProtocolError(
      SEND_TRANSACTION_ERROR_CODES.BAD_REQUEST_ERROR,
      `Network mismatch: requested ${payload.network}, active ${activeNetwork}`,
    );
  }

  if (payload.from !== undefined) {
    let fromAddr: Address;
    try {
      fromAddr = parseFlexibleAddress(payload.from);
    } catch {
      throw new ProtocolError(SEND_TRANSACTION_ERROR_CODES.BAD_REQUEST_ERROR, 'Invalid sender (from) address');
    }
    if (!fromAddr.equals(activeAddress)) {
      throw new ProtocolError(
        SEND_TRANSACTION_ERROR_CODES.BAD_REQUEST_ERROR,
        'Sender (from) address does not match connected account',
      );
    }
  }

  const msgs = payload.messages!;
  if (msgs.length === 0 || msgs.length > maxMessages) {
    throw new ProtocolError(
      SEND_TRANSACTION_ERROR_CODES.BAD_REQUEST_ERROR,
      `Message count must be between 1 and ${maxMessages}`,
    );
  }

  for (const m of msgs) {
    if (!m || typeof m !== 'object') {
      throw new ProtocolError(SEND_TRANSACTION_ERROR_CODES.BAD_REQUEST_ERROR, 'Invalid message entry');
    }
    try {
      parseFriendlyDestination(m.address);
    } catch (e) {
      throw new ProtocolError(
        SEND_TRANSACTION_ERROR_CODES.BAD_REQUEST_ERROR,
        e instanceof Error ? e.message : 'Invalid destination address',
      );
    }
    if (typeof m.amount !== 'string' || !/^\d+$/.test(m.amount)) {
      throw new ProtocolError(
        SEND_TRANSACTION_ERROR_CODES.BAD_REQUEST_ERROR,
        'Message amount must be a non-negative decimal string',
      );
    }
    if ((m as unknown as Record<string, unknown>).extra_currency !== undefined) {
      throw new ProtocolError(
        SEND_TRANSACTION_ERROR_CODES.BAD_REQUEST_ERROR,
        'extra_currency is not supported by this wallet',
      );
    }
    if (m.payload !== undefined) {
      try {
        Cell.fromBase64(m.payload);
      } catch {
        throw new ProtocolError(SEND_TRANSACTION_ERROR_CODES.BAD_REQUEST_ERROR, 'Invalid message payload BoC');
      }
    }
    if (m.stateInit !== undefined) {
      try {
        Cell.fromBase64(m.stateInit);
      } catch {
        throw new ProtocolError(SEND_TRANSACTION_ERROR_CODES.BAD_REQUEST_ERROR, 'Invalid message stateInit BoC');
      }
    }
  }

  return payload;
}

/**
 * Validate a `signData` payload strictly per spec/rpc.md § signData.
 */
export function validateSignDataPayload(
  rawParam: string,
  activeNetwork: string,
  activeAddress: Address,
): SignDataPayload {
  let payload: Record<string, unknown>;
  try {
    payload = JSON.parse(rawParam);
  } catch {
    throw new ProtocolError(SIGN_DATA_ERROR_CODES.BAD_REQUEST_ERROR, 'Malformed signData JSON');
  }
  if (!payload || typeof payload !== 'object') {
    throw new ProtocolError(SIGN_DATA_ERROR_CODES.BAD_REQUEST_ERROR, 'signData payload must be an object');
  }

  if (payload.network !== undefined && payload.network !== activeNetwork) {
    throw new ProtocolError(
      SIGN_DATA_ERROR_CODES.BAD_REQUEST_ERROR,
      `Network mismatch: requested ${String(payload.network)}, active ${activeNetwork}`,
    );
  }

  if (payload.from !== undefined) {
    if (typeof payload.from !== 'string') {
      throw new ProtocolError(SIGN_DATA_ERROR_CODES.BAD_REQUEST_ERROR, 'Invalid from address');
    }
    let fromAddr: Address;
    try {
      fromAddr = parseFlexibleAddress(payload.from);
    } catch {
      throw new ProtocolError(SIGN_DATA_ERROR_CODES.BAD_REQUEST_ERROR, 'Invalid from address');
    }
    if (!fromAddr.equals(activeAddress)) {
      throw new ProtocolError(
        SIGN_DATA_ERROR_CODES.BAD_REQUEST_ERROR,
        'Signer (from) address does not match connected account',
      );
    }
  }

  if (payload.type === 'text') {
    if (typeof payload.text !== 'string') {
      throw new ProtocolError(SIGN_DATA_ERROR_CODES.BAD_REQUEST_ERROR, 'signData text payload missing text');
    }
    return payload as unknown as SignDataPayload;
  }
  if (payload.type === 'binary') {
    if (typeof payload.bytes !== 'string') {
      throw new ProtocolError(SIGN_DATA_ERROR_CODES.BAD_REQUEST_ERROR, 'signData binary payload missing bytes');
    }
    return payload as unknown as SignDataPayload;
  }
  if (payload.type === 'cell') {
    if (typeof payload.schema !== 'string' || typeof payload.cell !== 'string') {
      throw new ProtocolError(SIGN_DATA_ERROR_CODES.BAD_REQUEST_ERROR, 'signData cell payload missing schema or cell');
    }
    try {
      Cell.fromBase64(payload.cell);
    } catch {
      throw new ProtocolError(SIGN_DATA_ERROR_CODES.BAD_REQUEST_ERROR, 'Invalid cell BoC in signData');
    }
    return payload as unknown as SignDataPayload;
  }

  throw new ProtocolError(SIGN_DATA_ERROR_CODES.BAD_REQUEST_ERROR, `Unsupported signData type: ${String(payload.type)}`);
}

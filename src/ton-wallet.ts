/**
 * Herak Wallet — TON Wallet contract layer (W5 v5r1 default + v4R2).
 * Implements self-custody key derivation, address/stateInit generation,
 * balance & seqno queries, and atomic multi-message external BOC signing/broadcast.
 */
import {
  Address,
  Cell,
  SendMode,
  beginCell,
  external,
  internal,
  loadMessage,
  loadStateInit,
  storeMessage,
  storeStateInit,
} from '@ton/core';
import {
  KeyPair,
  mnemonicNew,
  mnemonicToPrivateKey,
  mnemonicValidate,
} from '@ton/crypto';
import { WalletContractV4, WalletContractV5R1 } from '@ton/ton';

export type WalletVersion = 'v5r1' | 'v4r2';

export const DEFAULT_WALLET_VERSION: WalletVersion = 'v5r1';
export const TONCENTER_API = 'https://toncenter.com/api/v2';
export const MAINNET_NETWORK_ID = '-239';

export interface WalletAddressInfo {
  version: WalletVersion;
  address: Address;
  raw: string;
  friendlyNonBounceable: string;
  friendlyBounceable: string;
  publicKeyHex: string;
  walletStateInitBase64: string;
  maxMessages: number;
}

export interface OutgoingRawMessage {
  address: string;       // User-friendly TEP-2 address (bounceable or non-bounceable)
  amount: string;        // Decimal nanocoins string
  payload?: string;      // Optional base64 BoC
  stateInit?: string;    // Optional base64 BoC
}

export type ActiveWalletContract = WalletContractV5R1 | WalletContractV4;

export async function generateWalletMnemonic(): Promise<string[]> {
  return mnemonicNew(24);
}

export async function validateWalletMnemonic(words: string[]): Promise<boolean> {
  if (words.length !== 24) return false;
  return mnemonicValidate(words);
}

export async function deriveKeyPair(mnemonicStr: string): Promise<KeyPair> {
  const words = mnemonicStr.trim().split(/\s+/);
  return mnemonicToPrivateKey(words);
}

export function createWalletContract(
  publicKey: Buffer,
  version: WalletVersion = DEFAULT_WALLET_VERSION,
): ActiveWalletContract {
  if (version === 'v4r2') {
    return WalletContractV4.create({ workchain: 0, publicKey });
  }
  return WalletContractV5R1.create({ workchain: 0, publicKey });
}

export function getWalletMaxMessages(version: WalletVersion): number {
  return version === 'v5r1' ? 255 : 4;
}

export function getWalletAddressInfo(
  publicKey: Buffer,
  version: WalletVersion = DEFAULT_WALLET_VERSION,
): WalletAddressInfo {
  const contract = createWalletContract(publicKey, version);
  const address = contract.address;
  const stateInitCell = beginCell().store(storeStateInit(contract.init)).endCell();
  return {
    version,
    address,
    raw: address.toRawString(),
    friendlyNonBounceable: address.toString({ urlSafe: true, bounceable: false, testOnly: false }),
    friendlyBounceable: address.toString({ urlSafe: true, bounceable: true, testOnly: false }),
    publicKeyHex: publicKey.toString('hex'),
    walletStateInitBase64: stateInitCell.toBoc().toString('base64'),
    maxMessages: getWalletMaxMessages(version),
  };
}

/**
 * Parse a user-friendly TON address per TEP-2 and reject raw format
 * (per TON Connect spec/rpc.md § Raw Message).
 */
export function parseFriendlyDestination(addrStr: string): { address: Address; isBounceable: boolean } {
  if (!addrStr || typeof addrStr !== 'string') {
    throw new Error('Destination address is required');
  }
  if (/^-?\d+:[0-9a-fA-F]{64}$/.test(addrStr.trim())) {
    throw new Error('Raw address format is not allowed in sendTransaction messages');
  }
  const parsed = Address.parseFriendly(addrStr.trim());
  return { address: parsed.address, isBounceable: parsed.isBounceable };
}

/**
 * Parse either raw or friendly address (for `from` field per TON Connect 2025.08.12).
 */
export function parseFlexibleAddress(addrStr: string): Address {
  return Address.parse(addrStr.trim());
}

/**
 * Build a single atomic signed external message BOC for W5 (v5r1) or v4R2.
 * Returns the standard base64-encoded BoC of the signed external message.
 */
export function buildSignedExternalBoc(params: {
  keyPair: KeyPair;
  version: WalletVersion;
  seqno: number;
  messages: OutgoingRawMessage[];
  timeout?: number;
  includeStateInit?: boolean;
}): string {
  const { keyPair, version, seqno, messages, timeout, includeStateInit } = params;
  const contract = createWalletContract(keyPair.publicKey, version);

  const internalMessages = messages.map((m) => {
    const { address, isBounceable } = parseFriendlyDestination(m.address);
    const body = m.payload ? Cell.fromBase64(m.payload) : undefined;
    const init = m.stateInit ? loadStateInit(Cell.fromBase64(m.stateInit).beginParse()) : undefined;
    return internal({
      to: address,
      value: BigInt(m.amount),
      bounce: isBounceable,
      body,
      init,
    });
  });

  const sendMode = SendMode.PAY_GAS_SEPARATELY | SendMode.IGNORE_ERRORS;
  const body =
    version === 'v5r1'
      ? (contract as WalletContractV5R1).createTransfer({
          seqno,
          secretKey: keyPair.secretKey,
          sendMode,
          messages: internalMessages,
          timeout,
        })
      : (contract as WalletContractV4).createTransfer({
          seqno,
          secretKey: keyPair.secretKey,
          sendMode,
          messages: internalMessages,
          timeout,
        });

  const extMsg = external({
    to: contract.address,
    init: includeStateInit || seqno === 0 ? contract.init : undefined,
    body,
  });

  const extCell = beginCell().store(storeMessage(extMsg)).endCell();
  return extCell.toBoc().toString('base64');
}

export const TONAPI_API = 'https://tonapi.io/v2';
const REQUEST_INTERVAL_MS = 1100;
const MAX_ATTEMPTS = 3;

let requestQueue: Promise<unknown> = Promise.resolve();
let lastRequestFinished = 0;
let sendQueue: Promise<unknown> = Promise.resolve();

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

export class TransactionExpiredError extends Error {
  constructor() {
    super('Transaction request has expired');
    this.name = 'TransactionExpiredError';
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

class ChainError extends Error {
  constructor(message: string, readonly transient = false, readonly uncertain = false) {
    super(message);
    this.name = 'ChainError';
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

interface BroadcastState {
  uncertain: boolean;
}

interface RequestOptions {
  provider?: 'toncenter' | 'tonapi';
  broadcast?: boolean;
  validUntil?: number;
  state?: BroadcastState;
}

// The JSON shape depends on the endpoint; each caller validates the fields it uses.
type ApiData = Record<string, any>;

export function assertTransactionNotExpired(validUntil?: number): void {
  if (validUntil !== undefined && validUntil < Math.floor(Date.now() / 1000)) {
    throw new TransactionExpiredError();
  }
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function isSeqnoMismatch(error: unknown): boolean {
  const message = errorText(error);
  return /\bexit[ _-]?code\s*[=:]?\s*133\b/i.test(message)
    || /\bseqno(?:\s+is)?[\s:=]+(?:mismatch|invalid|incorrect|wrong|outdated|stale)\b/i.test(message)
    || /\b(?:mismatch(?:ed)?|invalid|incorrect|wrong|outdated|stale)\s+seqno\b/i.test(message);
}

function isDuplicateMessage(message: string): boolean {
  return /\bduplicate\b.*\bmessage\b|\bmessage\b.*\bduplicate\b/i.test(message);
}

function isDefinitiveRejection(message: string): boolean {
  return isSeqnoMismatch(message)
    || isDuplicateMessage(message)
    || /\bexit[ _-]?code\s*[=:]?\s*-?\d+/i.test(message);
}

function isRetryableStatus(status: number): boolean {
  return status === 429 || (status >= 500 && status <= 599);
}

function queuedRequest<T>(action: () => Promise<T>): Promise<T> {
  const run = requestQueue.then(async () => {
    if (lastRequestFinished > 0) {
      let wait = lastRequestFinished + REQUEST_INTERVAL_MS - Date.now();
      while (wait > 0) {
        await sleep(wait);
        wait = lastRequestFinished + REQUEST_INTERVAL_MS - Date.now();
      }
    }
    try {
      return await action();
    } finally {
      lastRequestFinished = Date.now();
    }
  });
  requestQueue = run.catch(() => undefined);
  return run;
}

function retryDelay(attempt: number, retryAfter: string | null): number {
  const backoff = Math.min(1000 * 2 ** attempt, 8000) + Math.floor(Math.random() * 500);
  if (!retryAfter) return backoff;
  const seconds = Number(retryAfter);
  if (Number.isFinite(seconds) && seconds >= 0) return Math.max(backoff, seconds * 1000);
  const date = Date.parse(retryAfter);
  return Number.isFinite(date) ? Math.max(backoff, date - Date.now()) : backoff;
}

async function requestWithRetry(url: string, init?: RequestInit, options: RequestOptions = {}): Promise<ApiData> {
  const provider = options.provider ?? 'toncenter';
  for (let attempt = 0; ; attempt++) {
    assertTransactionNotExpired(options.validUntil);
    let retryAfter: string | null = null;
    let failure: ChainError;

    const { res, text } = await queuedRequest(async () => {
      assertTransactionNotExpired(options.validUntil);
      try {
        const res = await fetch(url, init);
        const text = await res.text();
        return { res, text };
      } catch (e) {
        if (options.state) options.state.uncertain = true;
        throw new ChainError(errorText(e) || 'Network request failed', true, Boolean(options.broadcast));
      }
    });

    let data: ApiData | undefined;
    try {
      const parsed = text ? JSON.parse(text) : undefined;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) data = parsed;
    } catch {
      // Error responses may contain an HTML or empty body.
    }

    const bodyCode = data && data.ok === false && typeof data.code === 'number' ? data.code : undefined;
    const status = !res.ok ? res.status : bodyCode ?? res.status;
    const failed = !res.ok || (provider === 'toncenter' && data?.ok === false)
      || (bodyCode !== undefined && isRetryableStatus(bodyCode));

    if (!failed) {
      if (provider === 'tonapi' && options.broadcast) return data ?? {};
      if (!data || (provider === 'toncenter' && data.ok !== true)) {
        if (options.state) options.state.uncertain = true;
        throw new Error('Invalid response from TON API');
      }
      return data;
    }

    const message = data && typeof data.error === 'string' && data.error
      ? data.error
      : options.broadcast
        ? 'Broadcast failed (HTTP ' + status + ')'
        : 'TON API request failed (HTTP ' + status + ')';
    const definitive = status !== 429 && isDefinitiveRejection(message);
    const retryable = isRetryableStatus(status) && !definitive;
    const uncertain = Boolean(options.broadcast && status >= 500 && !definitive);
    if (uncertain && options.state) options.state.uncertain = true;
    failure = new ChainError(message, retryable, uncertain);
    retryAfter = res.headers.get('Retry-After');

    if (!failure.transient || attempt >= MAX_ATTEMPTS - 1) throw failure;

    const delay = retryDelay(attempt, retryAfter);
    assertTransactionNotExpired(options.validUntil);
    if (options.validUntil !== undefined
      && options.validUntil < Math.floor((Date.now() + delay) / 1000)) {
      throw new TransactionExpiredError();
    }
    await sleep(delay);
    assertTransactionNotExpired(options.validUntil);
  }
}

function tonCenter(apiBase: string, method: string, body?: unknown, options: RequestOptions = {}): Promise<ApiData> {
  return requestWithRetry(
    apiBase + '/' + method,
    body === undefined ? undefined : {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    },
    options,
  );
}

function canFallback(error: unknown, apiBase: string): boolean {
  return apiBase === TONCENTER_API && error instanceof Error && error.name === 'ChainError'
    && (error as ChainError).transient;
}

export async function fetchAddressBalance(friendlyAddr: string, apiBase = TONCENTER_API): Promise<bigint> {
  try {
    const data = await tonCenter(apiBase, 'getAddressBalance?address=' + encodeURIComponent(friendlyAddr));
    if ((typeof data.result !== 'string' && typeof data.result !== 'number') || !/^\d+$/.test(String(data.result))) {
      throw new Error('Failed to fetch balance');
    }
    return BigInt(data.result);
  } catch (e) {
    if (!canFallback(e, apiBase)) throw e;
    const account = await requestWithRetry(
      TONAPI_API + '/accounts/' + encodeURIComponent(friendlyAddr),
      undefined,
      { provider: 'tonapi' },
    );
    if (!Number.isSafeInteger(account.balance) || account.balance < 0) {
      throw new Error('Failed to fetch balance');
    }
    return BigInt(account.balance);
  }
}

type SeqnoResult = { seqno: number; isDeployed: boolean };

async function fetchTonApiSeqno(friendlyAddr: string): Promise<SeqnoResult> {
  const encoded = encodeURIComponent(friendlyAddr);
  const account = await requestWithRetry(TONAPI_API + '/accounts/' + encoded, undefined, { provider: 'tonapi' });
  if (account.status === 'nonexist' || account.status === 'uninit') {
    return { seqno: 0, isDeployed: false };
  }
  if (account.status !== 'active') throw new Error('Failed to fetch wallet seqno');
  const data = await requestWithRetry(TONAPI_API + '/wallet/' + encoded + '/seqno', undefined, { provider: 'tonapi' });
  if (!Number.isInteger(data.seqno) || data.seqno < 0 || data.seqno > 0xffffffff) {
    throw new Error('Failed to fetch wallet seqno');
  }
  return { seqno: data.seqno, isDeployed: true };
}

async function readUninitializedSeqno(friendlyAddr: string, apiBase: string, reason: string): Promise<SeqnoResult> {
  const state = await tonCenter(apiBase, 'getAddressState?address=' + encodeURIComponent(friendlyAddr));
  if (state.result === 'uninitialized') return { seqno: 0, isDeployed: false };
  throw new Error(reason || 'Failed to fetch wallet seqno');
}

export async function fetchWalletSeqno(
  friendlyAddr: string,
  apiBase = TONCENTER_API,
): Promise<SeqnoResult> {
  try {
    let data: ApiData;
    try {
      data = await tonCenter(apiBase, 'runGetMethod', { address: friendlyAddr, method: 'seqno', stack: [] });
    } catch (e) {
      if (e instanceof Error && e.name === 'ChainError' && !(e as ChainError).transient) {
        return await readUninitializedSeqno(friendlyAddr, apiBase, e.message);
      }
      throw e;
    }

    if (data.result?.exit_code !== 0) {
      return await readUninitializedSeqno(
        friendlyAddr,
        apiBase,
        'Failed to fetch wallet seqno (exit code ' + String(data.result?.exit_code) + ')',
      );
    }
    const stack = data.result.stack;
    if (Array.isArray(stack) && stack.length > 0 && Array.isArray(stack[0]) && stack[0][0] === 'num') {
      const raw = stack[0][1];
      const seqno = typeof raw === 'string' && /^0x[0-9a-f]+$/i.test(raw) ? parseInt(raw, 16) : NaN;
      if (Number.isSafeInteger(seqno) && seqno >= 0 && seqno <= 0xffffffff) {
        return { seqno, isDeployed: true };
      }
    }
    throw new Error('Failed to fetch wallet seqno');
  } catch (e) {
    if (!canFallback(e, apiBase)) throw e;
    return fetchTonApiSeqno(friendlyAddr);
  }
}

async function sendBroadcast(
  bocBase64: string,
  apiBase: string,
  validUntil: number | undefined,
  state: BroadcastState,
): Promise<string> {
  try {
    await tonCenter(apiBase, 'sendBocReturnHash', { boc: bocBase64 }, { broadcast: true, validUntil, state });
    return bocBase64;
  } catch (e) {
    if (!canFallback(e, apiBase)) throw e;
    assertTransactionNotExpired(validUntil);
    await requestWithRetry(
      TONAPI_API + '/blockchain/message',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ boc: bocBase64 }),
      },
      { provider: 'tonapi', broadcast: true, validUntil, state },
    );
    return bocBase64;
  }
}

export async function broadcastExternalBoc(
  bocBase64: string,
  apiBase = TONCENTER_API,
  validUntil?: number,
): Promise<string> {
  return sendBroadcast(bocBase64, apiBase, validUntil, { uncertain: false });
}

// TEP-467 normalized external-in message hash, used to look up a possibly accepted broadcast.
function normalizedMessageHash(bocBase64: string): string {
  const message = loadMessage(Cell.fromBase64(bocBase64).beginParse());
  if (message.info.type !== 'external-in') throw new Error('Expected an external message');
  return beginCell()
    .storeUint(0b10, 2)
    .storeUint(0, 2)
    .storeAddress(message.info.dest)
    .storeCoins(0)
    .storeBit(false)
    .storeBit(true)
    .storeRef(message.body)
    .endCell()
    .hash()
    .toString('hex');
}

async function wasBroadcastExecuted(bocBase64: string): Promise<boolean> {
  const data = await requestWithRetry(
    TONAPI_API + '/blockchain/messages/' + normalizedMessageHash(bocBase64) + '/transaction',
    undefined,
    { provider: 'tonapi' },
  );
  return data.success === true;
}

export async function sendWalletTransaction(
  params: {
    keyPair: KeyPair;
    version: WalletVersion;
    messages: OutgoingRawMessage[];
    validUntil?: number;
  },
  apiBase = TONCENTER_API,
): Promise<string> {
  const run = sendQueue.then(async () => {
    assertTransactionNotExpired(params.validUntil);
    const info = getWalletAddressInfo(params.keyPair.publicKey, params.version);
    let validUntil = params.validUntil;

    for (let attempt = 0; ; attempt++) {
      const { seqno, isDeployed } = await fetchWalletSeqno(info.friendlyNonBounceable, apiBase);
      assertTransactionNotExpired(validUntil);
      if (validUntil === undefined) validUntil = Math.floor(Date.now() / 1000) + 60;

      const bocBase64 = buildSignedExternalBoc({
        keyPair: params.keyPair,
        version: params.version,
        seqno,
        messages: params.messages,
        timeout: validUntil,
        includeStateInit: !isDeployed,
      });

      const state: BroadcastState = { uncertain: false };
      try {
        return await sendBroadcast(bocBase64, apiBase, validUntil, state);
      } catch (e) {
        assertTransactionNotExpired(validUntil);
        const mismatch = isSeqnoMismatch(e);
        const duplicate = isDuplicateMessage(errorText(e));
        if (!mismatch && !duplicate) throw e;

        // A previous 5xx or network failure may have hidden an accepted broadcast.
        // Never re-sign in that case, because doing so could send the payment twice.
        if (state.uncertain) {
          if (apiBase === TONCENTER_API) {
            try {
              if (await wasBroadcastExecuted(bocBase64)) return bocBase64;
            } catch {
              // Keep the original broadcast error if execution cannot be confirmed.
            }
          }
          throw e;
        }
        if (!mismatch || attempt >= 1) throw e;
        // The next iteration fetches a fresh seqno; a failed read aborts the send.
      }
    }
  });
  sendQueue = run.catch(() => undefined);
  return run;
}

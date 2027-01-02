import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Cell, loadMessage } from '@ton/core';
import { keyPairFromSeed } from '@ton/crypto';
import {
  TONCENTER_API,
  TONAPI_API,
  broadcastExternalBoc,
  fetchAddressBalance,
  fetchWalletSeqno,
  getWalletAddressInfo,
  isSeqnoMismatch,
  sendWalletTransaction,
} from '../src/ton-wallet';

const kp = keyPairFromSeed(Buffer.alloc(32, 9));
const info = getWalletAddressInfo(kp.publicKey, 'v5r1');
const addr = info.friendlyNonBounceable;
const MISMATCH = 'LITE_SERVER_UNKNOWN: cannot apply external message to current state : exitcode=133, steps=49';

interface Call {
  url: string;
  body?: any;
  start: number;
  end?: number;
}
type Reply = { status?: number; data?: unknown; raw?: string; headers?: Record<string, string>; networkError?: boolean };

let calls: Call[];
let testTime = Date.parse('2027-01-02T17:00:00Z');
let handler: (call: Call) => Reply | undefined;

const json = (data: unknown, status = 200): Reply => ({ data, status });
const limited = (): Reply => json({ ok: false, error: 'Ratelimit exceeded', code: 429 }, 429);
const seq = (n: number): Reply => json({ ok: true, result: { exit_code: 0, stack: [['num', '0x' + n.toString(16)]] } });

function endpoint(url: string): string {
  if (url.startsWith(TONCENTER_API + '/')) return url.slice(TONCENTER_API.length + 1).split('?')[0];
  return url;
}
function callsTo(name: string): Call[] {
  return calls.filter((c) => endpoint(c.url) === name);
}
function decode(boc: string, version: 'v5r1' | 'v4r2' = 'v5r1') {
  const body = loadMessage(Cell.fromBase64(boc).beginParse()).body.beginParse();
  if (version === 'v4r2') body.skip(512);
  else body.loadUint(32);
  body.loadUint(32);
  return { validUntil: body.loadUint(32), seqno: body.loadUint(32) };
}
function now(): number {
  return Math.floor(Date.now() / 1000);
}

async function settle<T>(promise: Promise<T>): Promise<{ value?: T; error?: Error }> {
  const result = promise.then(
    (value) => ({ value }),
    (error: Error) => ({ error }),
  );
  await vi.runAllTimersAsync();
  return result;
}

beforeEach(() => {
  vi.useFakeTimers();
  testTime += 60000;
  vi.setSystemTime(testTime);
  calls = [];
  handler = () => undefined;
  vi.spyOn(Math, 'random').mockReturnValue(0.5);
  let active = 0;
  vi.stubGlobal('fetch', vi.fn(async (input: string, init?: RequestInit) => {
    if (active !== 0) throw new Error('Concurrent API requests');
    active++;
    const call: Call = {
      url: String(input),
      body: init?.body ? JSON.parse(String(init.body)) : undefined,
      start: Date.now(),
    };
    calls.push(call);
    try {
      let reply = handler(call);
      if (!reply) {
        switch (endpoint(call.url)) {
          case 'getAddressBalance': reply = json({ ok: true, result: '1000' }); break;
          case 'runGetMethod': reply = seq(3); break;
          case 'getAddressState': reply = json({ ok: true, result: 'uninitialized' }); break;
          case 'sendBocReturnHash': reply = json({ ok: true, result: { hash: 'abc' } }); break;
          default:
            if (call.url === TONAPI_API + '/blockchain/message') reply = { status: 200, raw: '' };
            else if (call.url.startsWith(TONAPI_API + '/accounts/')) reply = json({ balance: 2000, status: 'active' });
            else if (call.url.startsWith(TONAPI_API + '/wallet/')) reply = json({ seqno: 3 });
            else throw new Error('Unexpected URL ' + call.url);
        }
      }
      if (reply.networkError) throw new Error('Network unavailable');
      return new Response(reply.raw ?? JSON.stringify(reply.data), {
        status: reply.status ?? 200,
        headers: reply.headers,
      });
    } finally {
      call.end = Date.now();
      active--;
    }
  }));
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('TonCenter throttling and retries', () => {
  it('serializes concurrent balance, seqno and broadcast calls with at least 1.1 seconds between them', async () => {
    const result = await settle(Promise.all([
      fetchAddressBalance(addr),
      fetchWalletSeqno(addr),
      broadcastExternalBoc('boc'),
    ]));
    expect(result.error).toBeUndefined();
    expect(result.value).toEqual([1000n, { seqno: 3, isDeployed: true }, 'boc']);
    expect(calls.map((c) => endpoint(c.url))).toEqual(['getAddressBalance', 'runGetMethod', 'sendBocReturnHash']);
    for (let i = 1; i < calls.length; i++) {
      expect(calls[i].start - calls[i - 1].end!).toBeGreaterThanOrEqual(1100);
    }
  });

  it('retries every TonCenter operation on 429 and 5xx', async () => {
    const seen = new Set<string>();
    handler = (c) => {
      const name = endpoint(c.url);
      if (name === 'runGetMethod') {
        if (!seen.has(name)) { seen.add(name); return limited(); }
        return json({ ok: true, result: { exit_code: -13, stack: [] } });
      }
      if (!seen.has(name)) {
        seen.add(name);
        return name === 'sendBocReturnHash' ? { status: 503, raw: '<html>Unavailable</html>' } : limited();
      }
      return undefined;
    };
    expect((await settle(fetchAddressBalance(addr))).value).toBe(1000n);
    expect((await settle(fetchWalletSeqno(addr))).value).toEqual({ seqno: 0, isDeployed: false });
    expect((await settle(broadcastExternalBoc('boc'))).value).toBe('boc');
    for (const name of ['getAddressBalance', 'runGetMethod', 'getAddressState', 'sendBocReturnHash']) {
      expect(callsTo(name)).toHaveLength(2);
    }
    expect(calls.some((c) => c.url.startsWith(TONAPI_API))).toBe(false);
  });

  it('uses exponential backoff with jitter', async () => {
    handler = (c) => endpoint(c.url) === 'getAddressBalance' && calls.length < 3 ? limited() : undefined;
    expect((await settle(fetchAddressBalance(addr))).value).toBe(1000n);
    expect(calls).toHaveLength(3);
    const firstRetry = calls[0].end! + 1250;
    const secondRetry = calls[1].end! + 2250;
    // The first retry is also constrained by the 1.1 s request interval.
    expect(calls[1].start).toBe(firstRetry);
    expect(calls[2].start).toBe(secondRetry);
  });

  it('honors Retry-After', async () => {
    handler = () => calls.length === 1
      ? { status: 429, raw: 'Too Many Requests', headers: { 'Retry-After': '5' } }
      : undefined;
    expect((await settle(fetchAddressBalance(addr))).value).toBe(1000n);
    expect(calls[1].start - calls[0].end!).toBe(5000);
  });

  it('does not retry non-transient HTTP errors', async () => {
    handler = () => json({ ok: false, error: 'Invalid message', code: 422 }, 422);
    const result = await settle(broadcastExternalBoc('boc'));
    expect(result.error?.message).toBe('Invalid message');
    expect(calls).toHaveLength(1);
    handler = () => undefined;
    expect((await settle(fetchAddressBalance(addr))).value).toBe(1000n);
  });

  it('falls back to TonAPI for balance, seqno and broadcast after three failed attempts', async () => {
    handler = (c) => c.url.startsWith(TONCENTER_API) ? limited() : undefined;
    expect((await settle(fetchAddressBalance(addr))).value).toBe(2000n);
    expect(callsTo('getAddressBalance')).toHaveLength(3);
    expect((await settle(fetchWalletSeqno(addr))).value).toEqual({ seqno: 3, isDeployed: true });
    expect(callsTo('runGetMethod')).toHaveLength(3);
    expect((await settle(broadcastExternalBoc('same-boc'))).value).toBe('same-boc');
    expect(callsTo('sendBocReturnHash').map((c) => c.body.boc)).toEqual(['same-boc', 'same-boc', 'same-boc']);
    expect(callsTo(TONAPI_API + '/blockchain/message')[0].body).toEqual({ boc: 'same-boc' });
  });

  it('retries a failed fallback broadcast and does not retry a custom endpoint on mainnet TonAPI', async () => {
    let fallbackCalls = 0;
    handler = (c) => {
      if (c.url === TONAPI_API + '/blockchain/message') {
        fallbackCalls++;
        return fallbackCalls === 1 ? { status: 502, raw: '' } : undefined;
      }
      return limited();
    };
    expect((await settle(broadcastExternalBoc('boc'))).value).toBe('boc');
    expect(fallbackCalls).toBe(2);

    calls.length = 0;
    const custom = await settle(fetchAddressBalance(addr, 'https://testnet.toncenter.com/api/v2'));
    expect(custom.error).toBeDefined();
    expect(calls).toHaveLength(3);
    expect(calls.every((c) => c.url.startsWith('https://testnet.toncenter.com/'))).toBe(true);
  });
});

describe('seqno safety and transaction expiration', () => {
  const send = (validUntil?: number) => sendWalletTransaction({
    keyPair: kp,
    version: 'v5r1',
    messages: [{ address: addr, amount: '1' }],
    validUntil,
  });

  it('does not sign or broadcast when every seqno read fails', async () => {
    handler = () => limited();
    const result = await settle(send());
    expect(result.error?.message).toBe('Ratelimit exceeded');
    expect(callsTo('sendBocReturnHash')).toHaveLength(0);
    expect(callsTo(TONAPI_API + '/blockchain/message')).toHaveLength(0);
  });

  it('returns seqno zero only for a confirmed uninitialized wallet', async () => {
    handler = (c) => endpoint(c.url) === 'runGetMethod'
      ? json({ ok: true, result: { exit_code: -13, stack: [] } })
      : undefined;
    const deployed = await settle(send());
    expect(deployed.error).toBeUndefined();
    const message = loadMessage(Cell.fromBase64(deployed.value!).beginParse());
    expect(decode(deployed.value!).seqno).toBe(0);
    expect(message.init).toBeTruthy();

    handler = (c) => {
      if (endpoint(c.url) === 'runGetMethod') return json({ ok: true, result: { exit_code: -14, stack: [] } });
      if (endpoint(c.url) === 'getAddressState') return json({ ok: true, result: 'active' });
      return undefined;
    };
    expect((await settle(fetchWalletSeqno(addr))).error).toBeDefined();

    handler = (c) => endpoint(c.url) === 'runGetMethod'
      ? json({ ok: true, result: { exit_code: 0, stack: [] } })
      : undefined;
    expect((await settle(fetchWalletSeqno(addr))).error).toBeDefined();
  });

  it.each(['v5r1', 'v4r2'] as const)('refetches seqno and re-signs once for %s without changing validUntil', async (version) => {
    let reads = 0;
    let broadcasts = 0;
    handler = (c) => {
      if (endpoint(c.url) === 'runGetMethod') return seq(++reads === 1 ? 3 : 4);
      if (endpoint(c.url) === 'sendBocReturnHash' && ++broadcasts === 1) {
        return json({ ok: false, error: MISMATCH, code: 500 }, 500);
      }
      return undefined;
    };
    const validUntil = now() + 600;
    const result = await settle(sendWalletTransaction({
      keyPair: kp, version, messages: [{ address: addr, amount: '1' }], validUntil,
    }));
    expect(result.error).toBeUndefined();
    expect(reads).toBe(2);
    const sent = callsTo('sendBocReturnHash');
    expect(sent).toHaveLength(2);
    expect(decode(sent[0].body.boc, version)).toEqual({ seqno: 3, validUntil });
    expect(decode(sent[1].body.boc, version)).toEqual({ seqno: 4, validUntil });
    expect(result.value).toBe(sent[1].body.boc);
  });

  it('stops after the second seqno mismatch', async () => {
    handler = (c) => endpoint(c.url) === 'sendBocReturnHash'
      ? json({ ok: false, error: 'seqno mismatch' }, 400)
      : undefined;
    const result = await settle(send());
    expect(result.error?.message).toBe('seqno mismatch');
    expect(callsTo('runGetMethod')).toHaveLength(2);
    expect(callsTo('sendBocReturnHash')).toHaveLength(2);
  });

  it('does not re-sign if refreshing the seqno fails', async () => {
    let rejected = false;
    handler = (c) => {
      if (rejected) return limited();
      if (endpoint(c.url) === 'sendBocReturnHash') {
        rejected = true;
        return json({ ok: false, error: MISMATCH }, 500);
      }
      return undefined;
    };
    expect((await settle(send())).error).toBeDefined();
    expect(callsTo('sendBocReturnHash')).toHaveLength(1);
  });

  it('does not broadcast an already expired transaction', async () => {
    const result = await settle(send(now() - 1));
    expect(result.error?.message).toBe('Transaction request has expired');
    expect(calls).toHaveLength(0);
  });

  it('checks expiration after waiting in the request queue', async () => {
    handler = (c) => {
      if (endpoint(c.url) === 'getAddressBalance') vi.setSystemTime(Date.now() + 2000);
      return undefined;
    };
    const first = fetchAddressBalance(addr);
    const second = broadcastExternalBoc('boc', TONCENTER_API, now() + 1);
    const expired = second.catch((error: Error) => error);
    await settle(first);
    expect((await settle(expired)).value).toMatchObject({ message: 'Transaction request has expired' });
    expect(callsTo('sendBocReturnHash')).toHaveLength(0);
  });

  it('stops retries and fallback when the transaction expires', async () => {
    handler = (c) => {
      if (endpoint(c.url) === 'sendBocReturnHash') {
        vi.setSystemTime(Date.now() + 10000);
        return limited();
      }
      return undefined;
    };
    const result = await settle(send(now() + 10));
    expect(result.error?.message).toBe('Transaction request has expired');
    expect(callsTo('sendBocReturnHash')).toHaveLength(1);
    expect(callsTo(TONAPI_API + '/blockchain/message')).toHaveLength(0);
  });

  it('does not re-sign an expired transaction after a seqno mismatch', async () => {
    handler = (c) => {
      if (endpoint(c.url) === 'sendBocReturnHash') {
        vi.setSystemTime(Date.now() + 10000);
        return json({ ok: false, error: MISMATCH }, 500);
      }
      return undefined;
    };
    const result = await settle(send(now() + 5));
    expect(result.error?.message).toBe('Transaction request has expired');
    expect(callsTo('runGetMethod')).toHaveLength(1);
    expect(callsTo('sendBocReturnHash')).toHaveLength(1);
  });

  it('does not send a duplicate payment after an ambiguous server error', async () => {
    let broadcasts = 0;
    handler = (c) => {
      if (endpoint(c.url) === 'sendBocReturnHash') {
        return ++broadcasts === 1
          ? json({ ok: false, error: 'Gateway timeout' }, 504)
          : json({ ok: false, error: MISMATCH }, 500);
      }
      if (c.url.startsWith(TONAPI_API + '/blockchain/messages/')) return json({ success: true });
      return undefined;
    };
    const result = await settle(send());
    expect(result.error).toBeUndefined();
    expect(result.value).toBe(callsTo('sendBocReturnHash')[0].body.boc);
    expect(callsTo('runGetMethod')).toHaveLength(1);

    broadcasts = 0;
    calls.length = 0;
    const previous = handler;
    handler = (c) => c.url.startsWith(TONAPI_API + '/blockchain/messages/')
      ? json({ error: 'transaction not found' }, 404)
      : previous(c);
    expect((await settle(send())).error?.message).toBe(MISMATCH);
    expect(callsTo('runGetMethod')).toHaveLength(1);
    expect(callsTo('sendBocReturnHash')).toHaveLength(2);
  });

  it('recognizes only actual seqno mismatch errors', () => {
    expect(isSeqnoMismatch(new Error(MISMATCH))).toBe(true);
    expect(isSeqnoMismatch(new Error('exit_code: 133'))).toBe(true);
    expect(isSeqnoMismatch(new Error('invalid seqno'))).toBe(true);
    expect(isSeqnoMismatch(new Error('exitcode=35, gas_used=133'))).toBe(false);
    expect(isSeqnoMismatch(new Error('exitcode=1330'))).toBe(false);
  });
});

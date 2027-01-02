import { describe, it, expect } from 'vitest';
import { Cell, beginCell } from '@ton/core';
import { sha256_sync } from '@ton/crypto';
import { SessionCrypto, hexToByteArray } from '@tonconnect/protocol';
import nacl from 'tweetnacl';
import {
  MAINNET_NETWORK_ID,
  buildSignedExternalBoc,
  deriveKeyPair,
  generateWalletMnemonic,
  getWalletAddressInfo,
} from '../src/ton-wallet';
import {
  buildTonProofReply,
  crc32,
  encodeDnsDomain,
  isValidAppDomain,
  signDataPayload,
  verifyTonProofReply,
} from '../src/tonconnect-crypto';
import {
  CONNECT_EVENT_ERROR_CODES,
  CONNECT_ITEM_ERROR_CODES,
  ProtocolError,
  SEND_TRANSACTION_ERROR_CODES,
  SIGN_DATA_ERROR_CODES,
  StoredSession,
  buildConnectEventError,
  buildConnectEventSuccess,
  buildDisconnectEvent,
  buildDisconnectResponse,
  checkAndAdvanceRpcId,
  parseConnectUrl,
  validateManifest,
  validateSendTransactionPayload,
  validateSignDataPayload,
} from '../src/tonconnect-protocol';

describe('Herak Wallet TON Connect v2 (2026.05.18)', async () => {
  const words = await generateWalletMnemonic();
  const kp = await deriveKeyPair(words.join(' '));
  const w5 = getWalletAddressInfo(kp.publicKey, 'v5r1');
  const v4 = getWalletAddressInfo(kp.publicKey, 'v4r2');

  it('derives W5 v5r1 and v4R2 with StateInit hash matching address hash', () => {
    expect(w5.maxMessages).toBe(255);
    expect(v4.maxMessages).toBe(4);
    expect(w5.raw).not.toBe(v4.raw);
    expect(w5.friendlyNonBounceable.startsWith('UQ')).toBe(true);
    expect(w5.friendlyBounceable.startsWith('EQ')).toBe(true);

    const stateInitCell = Cell.fromBase64(w5.walletStateInitBase64);
    expect(stateInitCell.hash().equals(w5.address.hash)).toBe(true);
  });

  it('parses both universal links and tc:// unified deeplinks', () => {
    const dappId = 'a'.repeat(64);
    const req = { manifestUrl: 'https://tonportfolio.app/tonconnect-manifest.json', items: [{ name: 'ton_addr' }] };
    const rEnc = encodeURIComponent(JSON.stringify(req));

    const u1 = parseConnectUrl(`https://herak-wallet.vercel.app/?v=2&id=${dappId}&r=${rEnc}&ret=back&trace_id=0196e8c0-1111-7000-8000-000000000001`);
    expect(u1.dappClientId).toBe(dappId);
    expect(u1.ret).toBe('back');
    expect(u1.traceId).toBe('0196e8c0-1111-7000-8000-000000000001');

    const u2 = parseConnectUrl(`tc://?v=2&id=${dappId}&r=${rEnc}&ret=none`);
    expect(u2.dappClientId).toBe(dappId);
    expect(u2.ret).toBe('none');

    expect(() => parseConnectUrl(`tc://?v=1&id=${dappId}&r=${rEnc}`)).toThrow(ProtocolError);
  });

  it('validates dApp manifest and enforces 2025.03.18 domain-binding rules', () => {
    const { manifest, domain } = validateManifest({
      url: 'https://tonportfolio.app/',
      name: 'TON Portfolio',
      iconUrl: 'https://tonportfolio.app/icon-180.png',
    });
    expect(manifest.name).toBe('TON Portfolio');
    expect(domain).toBe('tonportfolio.app');

    expect(isValidAppDomain('tonportfolio.app')).toBe(true);
    expect(isValidAppDomain('tonkeeper')).toBe(false);
    expect(isValidAppDomain('tonhub')).toBe(false);

    try {
      validateManifest({ url: 'https://tonkeeper', name: 'Bad', iconUrl: 'https://tonkeeper/i.png' });
      expect.fail('Should reject bare domain');
    } catch (e) {
      expect((e as ProtocolError).code).toBe(CONNECT_EVENT_ERROR_CODES.MANIFEST_CONTENT_ERROR);
    }
  });

  it('builds ConnectEvent with ton_addr, verified ton_proof, and 400 for unknown items', () => {
    const ev = buildConnectEventSuccess({
      eventId: 1,
      connectRequest: {
        manifestUrl: 'https://tonportfolio.app/tonconnect-manifest.json',
        items: [
          { name: 'ton_addr' },
          { name: 'ton_proof', payload: 'challenge-nonce-123' },
          { name: 'unknown_future_item' },
        ],
      },
      walletInfo: w5,
      secretKey: kp.secretKey,
      domain: 'tonportfolio.app',
    });

    expect(ev.event).toBe('connect');
    expect(ev.payload.device.appName).toBe('herak-wallet');
    expect(ev.payload.device.platform).toBe('browser');
    expect(ev.payload.device.maxProtocolVersion).toBe(2);
    expect(ev.payload.device.features).toEqual([
      'SendTransaction',
      { name: 'SendTransaction', maxMessages: 255, extraCurrencySupported: false },
      { name: 'SignData', types: ['text', 'binary', 'cell'] },
    ]);
    expect(ev.payload.items).toHaveLength(3);

    const proofReply = ev.payload.items[1] as ReturnType<typeof buildTonProofReply>;
    expect(verifyTonProofReply({ address: w5.address, publicKey: kp.publicKey, reply: proofReply })).toBe(true);

    const unknownReply = ev.payload.items[2] as { name: string; error: { code: number } };
    expect(unknownReply.error.code).toBe(CONNECT_ITEM_ERROR_CODES.METHOD_NOT_SUPPORTED);

    const errEv = buildConnectEventError(1, CONNECT_EVENT_ERROR_CODES.USER_REJECTS_ERROR, 'User declined');
    expect(errEv.event).toBe('connect_error');
    expect(errEv.payload.code).toBe(300);
  });

  it('advertises the legacy SendTransaction string together with object features for v4R2', () => {
    const ev = buildConnectEventSuccess({
      eventId: 1,
      connectRequest: {
        manifestUrl: 'https://tonportfolio.app/tonconnect-manifest.json',
        items: [{ name: 'ton_addr' }],
      },
      walletInfo: v4,
      secretKey: kp.secretKey,
      domain: 'tonportfolio.app',
    });
    const wire = JSON.parse(JSON.stringify(ev));
    expect(wire.payload.device.features).toEqual([
      'SendTransaction',
      { name: 'SendTransaction', maxMessages: 4, extraCurrencySupported: false },
      { name: 'SignData', types: ['text', 'binary', 'cell'] },
    ]);
  });

  it('validates sendTransaction constraints and builds atomic W5 external BoC', () => {
    const now = 1_800_000_000;
    const validPayload = JSON.stringify({
      valid_until: now + 300,
      network: MAINNET_NETWORK_ID,
      from: w5.raw, // raw from allowed since 2025.08.12
      messages: [
        { address: w5.friendlyNonBounceable, amount: '10000000' },
        {
          address: w5.friendlyBounceable,
          amount: '5000000',
          payload: beginCell().storeUint(0, 32).storeStringTail('test').endCell().toBoc().toString('base64'),
        },
      ],
    });

    const parsed = validateSendTransactionPayload(validPayload, MAINNET_NETWORK_ID, w5.address, w5.maxMessages, now);
    expect(parsed.messages).toHaveLength(2);

    const boc = buildSignedExternalBoc({
      keyPair: kp,
      version: 'v5r1',
      seqno: 1,
      messages: parsed.messages!,
      timeout: now + 300,
    });
    const decoded = Cell.fromBase64(boc);
    expect(decoded.bits.length).toBeGreaterThan(0);

    // Reject expired
    expect(() =>
      validateSendTransactionPayload(
        JSON.stringify({ valid_until: now - 10, messages: [{ address: w5.friendlyNonBounceable, amount: '1' }] }),
        MAINNET_NETWORK_ID, w5.address, w5.maxMessages, now,
      ),
    ).toThrow(ProtocolError);

    // Reject raw destination address
    try {
      validateSendTransactionPayload(
        JSON.stringify({ messages: [{ address: w5.raw, amount: '1' }] }),
        MAINNET_NETWORK_ID, w5.address, w5.maxMessages, now,
      );
      expect.fail('Should reject raw destination address');
    } catch (e) {
      expect((e as ProtocolError).code).toBe(SEND_TRANSACTION_ERROR_CODES.BAD_REQUEST_ERROR);
    }

    // Reject network mismatch
    expect(() =>
      validateSendTransactionPayload(
        JSON.stringify({ network: '-3', messages: [{ address: w5.friendlyNonBounceable, amount: '1' }] }),
        MAINNET_NETWORK_ID, w5.address, w5.maxMessages, now,
      ),
    ).toThrow(ProtocolError);
  });

  it('signs and verifies signData for text, binary, and cell variants', () => {
    const domain = 'tonportfolio.app';
    const ts = 1_800_000_000;

    // text
    const textPayload = validateSignDataPayload(
      JSON.stringify({ type: 'text', text: 'Login to TON Portfolio', network: '-239', from: w5.friendlyNonBounceable }),
      MAINNET_NETWORK_ID,
      w5.address,
    );
    const textRes = signDataPayload({ address: w5.address, secretKey: kp.secretKey, domain, payload: textPayload, timestamp: ts });
    expect(textRes.address).toBe(w5.raw);
    expect(textRes.signature.length).toBeGreaterThan(40);

    // binary
    const binPayload = validateSignDataPayload(
      JSON.stringify({ type: 'binary', bytes: Buffer.from('hello-ton').toString('base64') }),
      MAINNET_NETWORK_ID,
      w5.address,
    );
    const binRes = signDataPayload({ address: w5.address, secretKey: kp.secretKey, domain, payload: binPayload, timestamp: ts });
    expect(binRes.signature.length).toBeGreaterThan(40);

    // cell
    const cellB64 = beginCell().storeUint(42, 32).endCell().toBoc().toString('base64');
    const schema = 'test#0000002a = Test;';
    const cellPayload = validateSignDataPayload(
      JSON.stringify({ type: 'cell', schema, cell: cellB64 }),
      MAINNET_NETWORK_ID,
      w5.address,
    );
    const cellRes = signDataPayload({ address: w5.address, secretKey: kp.secretKey, domain, payload: cellPayload, timestamp: ts });

    // Independent verification of cell signature
    expect(encodeDnsDomain('tonportfolio.app')).toBe('app\0tonportfolio\0');
    const verifyCell = beginCell()
      .storeUint(0x75569022, 32)
      .storeUint(crc32(schema), 32)
      .storeUint(BigInt(ts), 64)
      .storeAddress(w5.address)
      .storeStringRefTail(encodeDnsDomain(domain))
      .storeRef(Cell.fromBase64(cellB64))
      .endCell();
    expect(
      nacl.sign.detached.verify(
        new Uint8Array(verifyCell.hash()),
        new Uint8Array(Buffer.from(cellRes.signature, 'base64')),
        new Uint8Array(kp.publicKey),
      ),
    ).toBe(true);

    // Reject wrong network
    try {
      validateSignDataPayload(JSON.stringify({ type: 'text', text: 'x', network: '-3' }), MAINNET_NETWORK_ID, w5.address);
      expect.fail('Should reject network mismatch');
    } catch (e) {
      expect((e as ProtocolError).code).toBe(SIGN_DATA_ERROR_CODES.BAD_REQUEST_ERROR);
    }
  });

  it('enforces strictly monotonic RPC ids and SessionCrypto E2E encryption', () => {
    const sess: StoredSession = {
      id: '1'.repeat(64),
      secretKeyHex: '2'.repeat(64),
      dappClientId: '3'.repeat(64),
      dappName: 'TON Portfolio',
      dappUrl: 'https://tonportfolio.app',
      dappDomain: 'tonportfolio.app',
      dappIconUrl: 'https://tonportfolio.app/icon-180.png',
      manifestUrl: 'https://tonportfolio.app/tonconnect-manifest.json',
      walletAddressRaw: w5.raw,
      walletVersion: 'v5r1',
      network: '-239',
      lastRpcId: null,
      lastEventId: 1,
      createdAt: Date.now(),
    };
    expect(checkAndAdvanceRpcId(sess, '1')).toBe(true);
    expect(checkAndAdvanceRpcId(sess, '1')).toBe(false);
    expect(checkAndAdvanceRpcId(sess, '0')).toBe(false);
    expect(checkAndAdvanceRpcId(sess, '2')).toBe(true);
    expect(buildDisconnectResponse('2')).toEqual({ result: {}, id: '2' });
    expect(buildDisconnectEvent(2)).toEqual({ event: 'disconnect', id: 2, payload: {} });

    const dappSc = new SessionCrypto();
    const walletSc = new SessionCrypto();
    const enc = walletSc.encrypt(JSON.stringify({ hello: 'ton-connect' }), hexToByteArray(dappSc.sessionId));
    const dec = dappSc.decrypt(enc, hexToByteArray(walletSc.sessionId));
    expect(JSON.parse(dec)).toEqual({ hello: 'ton-connect' });
  });
});

/**
 * Herak Wallet — TON Connect v2 (2026.05.18) cryptography layer.
 * Modified/adapted per Apache-2.0 LICENSE/NOTICE from TON Connect Specification
 * (spec/session.md, spec/connect.md, spec/rpc.md) using official @tonconnect/protocol.
 */
import { Address, Cell, beginCell } from '@ton/core';
import { sha256_sync } from '@ton/crypto';
import { SessionCrypto, KeyPair as TcKeyPair } from '@tonconnect/protocol';
import nacl from 'tweetnacl';

export { SessionCrypto };
export type { TcKeyPair };

export interface TonProofReplySuccess {
  name: 'ton_proof';
  proof: {
    timestamp: number;
    domain: {
      lengthBytes: number;
      value: string;
    };
    signature: string;
    payload: string;
  };
}

export type SignDataPayload =
  | { type: 'text'; text: string; network?: string; from?: string }
  | { type: 'binary'; bytes: string; network?: string; from?: string }
  | { type: 'cell'; schema: string; cell: string; network?: string; from?: string };

export interface SignDataResult {
  signature: string;
  address: string;
  timestamp: number;
  domain: string;
  payload: SignDataPayload;
}

/**
 * Domain-binding rule (TON Connect 2025.03.18, spec/connect.md):
 * Domain MUST contain at least one '.' with valid characters on both sides.
 * Bare names like 'tonkeeper' or 'tonhub' MUST NOT be accepted from external dApps.
 */
export function isValidAppDomain(domain: string): boolean {
  if (!domain || typeof domain !== 'string') return false;
  const host = domain.split(':')[0];
  if (!host.includes('.')) return false;
  const parts = host.split('.');
  if (parts.length < 2) return false;
  return parts.every((p) => p.length > 0 && /^[a-zA-Z0-9-]+$/.test(p));
}

/**
 * Compute standard IEEE 802.3 CRC-32 (unsigned 32-bit) for signData cell schema_hash.
 */
const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function crc32(input: string | Uint8Array): number {
  const bytes = typeof input === 'string' ? Buffer.from(input, 'utf8') : input;
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * Encode app domain in TEP-81 DNS wire format:
 * labels reversed, each terminated by NUL byte, e.g. "app.example.com" -> "com\0example\0app\0".
 */
export function encodeDnsDomain(domain: string): string {
  const host = domain.split(':')[0].toLowerCase().replace(/\.$/, '');
  const labels = host.split('.').reverse();
  return labels.join('\0') + '\0';
}

/**
 * Build a TON Connect `ton_proof` reply per spec/connect.md § Address proof signature.
 */
export function buildTonProofReply(params: {
  address: Address;
  secretKey: Uint8Array;
  domain: string;
  payload: string;
  timestamp?: number;
}): TonProofReplySuccess {
  const { address, secretKey, domain, payload } = params;
  if (!isValidAppDomain(domain)) {
    throw new Error(`Invalid AppDomain for ton_proof: ${domain}`);
  }
  const timestamp = params.timestamp ?? Math.floor(Date.now() / 1000);

  const wcBuf = Buffer.alloc(4);
  wcBuf.writeInt32BE(address.workChain, 0);

  const domainBuf = Buffer.from(domain, 'utf8');
  const domainLenBuf = Buffer.alloc(4);
  domainLenBuf.writeUInt32LE(domainBuf.length, 0);

  const tsBuf = Buffer.alloc(8);
  tsBuf.writeBigUInt64LE(BigInt(timestamp), 0);

  const payloadBuf = Buffer.from(payload, 'utf8');

  const msg = Buffer.concat([
    Buffer.from('ton-proof-item-v2/', 'utf8'),
    wcBuf,
    address.hash,
    domainLenBuf,
    domainBuf,
    tsBuf,
    payloadBuf,
  ]);

  const msgHash = sha256_sync(msg);
  const fullMsg = Buffer.concat([
    Buffer.from([0xff, 0xff]),
    Buffer.from('ton-connect', 'utf8'),
    msgHash,
  ]);
  const fullHash = sha256_sync(fullMsg);
  const signature = nacl.sign.detached(new Uint8Array(fullHash), new Uint8Array(secretKey));

  return {
    name: 'ton_proof',
    proof: {
      timestamp,
      domain: {
        lengthBytes: domainBuf.length,
        value: domain,
      },
      signature: Buffer.from(signature).toString('base64'),
      payload,
    },
  };
}

/**
 * Verify a `ton_proof` reply (used in unit tests and self-checks).
 */
export function verifyTonProofReply(params: {
  address: Address;
  publicKey: Uint8Array;
  reply: TonProofReplySuccess;
}): boolean {
  const { address, publicKey, reply } = params;
  const { timestamp, domain, signature, payload } = reply.proof;

  const wcBuf = Buffer.alloc(4);
  wcBuf.writeInt32BE(address.workChain, 0);

  const domainBuf = Buffer.from(domain.value, 'utf8');
  if (domainBuf.length !== domain.lengthBytes) return false;
  const domainLenBuf = Buffer.alloc(4);
  domainLenBuf.writeUInt32LE(domainBuf.length, 0);

  const tsBuf = Buffer.alloc(8);
  tsBuf.writeBigUInt64LE(BigInt(timestamp), 0);

  const msg = Buffer.concat([
    Buffer.from('ton-proof-item-v2/', 'utf8'),
    wcBuf,
    address.hash,
    domainLenBuf,
    domainBuf,
    tsBuf,
    Buffer.from(payload, 'utf8'),
  ]);
  const msgHash = sha256_sync(msg);
  const fullMsg = Buffer.concat([
    Buffer.from([0xff, 0xff]),
    Buffer.from('ton-connect', 'utf8'),
    msgHash,
  ]);
  const fullHash = sha256_sync(fullMsg);
  return nacl.sign.detached.verify(
    new Uint8Array(fullHash),
    new Uint8Array(Buffer.from(signature, 'base64')),
    new Uint8Array(publicKey),
  );
}

/**
 * Sign a `signData` payload (`text`, `binary`, or `cell`) per spec/rpc.md § signData.
 */
export function signDataPayload(params: {
  address: Address;
  secretKey: Uint8Array;
  domain: string;
  payload: SignDataPayload;
  timestamp?: number;
}): SignDataResult {
  const { address, secretKey, domain, payload } = params;
  if (!isValidAppDomain(domain)) {
    throw new Error(`Invalid AppDomain for signData: ${domain}`);
  }
  const timestamp = params.timestamp ?? Math.floor(Date.now() / 1000);

  let hashToSign: Buffer;
  if (payload.type === 'text' || payload.type === 'binary') {
    const wcBuf = Buffer.alloc(4);
    wcBuf.writeInt32BE(address.workChain, 0);

    const domBuf = Buffer.from(domain, 'utf8');
    const domLenBuf = Buffer.alloc(4);
    domLenBuf.writeUInt32BE(domBuf.length, 0);

    const tsBuf = Buffer.alloc(8);
    tsBuf.writeBigUInt64BE(BigInt(timestamp), 0);

    const dataBuf =
      payload.type === 'text'
        ? Buffer.from(payload.text, 'utf8')
        : Buffer.from(payload.bytes, 'base64');
    const dataLenBuf = Buffer.alloc(4);
    dataLenBuf.writeUInt32BE(dataBuf.length, 0);

    const prefixBuf = Buffer.from(payload.type === 'text' ? 'txt' : 'bin', 'utf8');

    const message = Buffer.concat([
      Buffer.from([0xff, 0xff]),
      Buffer.from('ton-connect/sign-data/', 'utf8'),
      wcBuf,
      address.hash,
      domLenBuf,
      domBuf,
      tsBuf,
      prefixBuf,
      dataLenBuf,
      dataBuf,
    ]);
    hashToSign = sha256_sync(message);
  } else if (payload.type === 'cell') {
    const payloadCell = Cell.fromBase64(payload.cell);
    const encodedDomain = encodeDnsDomain(domain);
    const cell = beginCell()
      .storeUint(0x75569022, 32)
      .storeUint(crc32(payload.schema), 32)
      .storeUint(BigInt(timestamp), 64)
      .storeAddress(address)
      .storeStringRefTail(encodedDomain)
      .storeRef(payloadCell)
      .endCell();
    hashToSign = cell.hash();
  } else {
    throw new Error('Unsupported signData payload type');
  }

  const signature = nacl.sign.detached(new Uint8Array(hashToSign), new Uint8Array(secretKey));

  return {
    signature: Buffer.from(signature).toString('base64'),
    address: address.toRawString(),
    timestamp,
    domain,
    payload,
  };
}

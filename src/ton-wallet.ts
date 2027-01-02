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

export async function fetchAddressBalance(friendlyAddr: string, apiBase = TONCENTER_API): Promise<bigint> {
  const res = await fetch(`${apiBase}/getAddressBalance?address=${encodeURIComponent(friendlyAddr)}`);
  const data = await res.json();
  if (!data.ok) throw new Error(data.error || 'Failed to fetch balance');
  return BigInt(data.result);
}

export async function fetchWalletSeqno(
  friendlyAddr: string,
  apiBase = TONCENTER_API,
): Promise<{ seqno: number; isDeployed: boolean }> {
  const res = await fetch(`${apiBase}/runGetMethod`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ address: friendlyAddr, method: 'seqno', stack: [] }),
  });
  const data = await res.json();
  if (!data.ok || data.result?.exit_code !== 0) {
    // Uninitialized contract -> seqno = 0
    return { seqno: 0, isDeployed: false };
  }
  const stack = data.result.stack;
  if (Array.isArray(stack) && stack.length > 0 && stack[0][0] === 'num') {
    return { seqno: parseInt(stack[0][1], 16), isDeployed: true };
  }
  return { seqno: 0, isDeployed: false };
}

export async function broadcastExternalBoc(bocBase64: string, apiBase = TONCENTER_API): Promise<string> {
  const res = await fetch(`${apiBase}/sendBocReturnHash`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ boc: bocBase64 }),
  });
  const data = await res.json();
  if (!data.ok) {
    throw new Error(data.error || 'Broadcast failed');
  }
  return bocBase64;
}

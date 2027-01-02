/**
 * Herak Wallet — Main UI controller & TON Connect v2 (2026.05.18) wallet runtime.
 * Supports W5 (v5r1, default) and v4R2 self-custody TON wallets in browser localStorage
 * with PBKDF2 + AES-GCM encryption, multi-session HTTP SSE bridge, ton_proof,
 * atomic sendTransaction, signData (text/binary/cell), and disconnect.
 */
import { KeyPair } from '@ton/crypto';
import { SessionCrypto } from '@tonconnect/protocol';
import {
  DEFAULT_WALLET_VERSION,
  MAINNET_NETWORK_ID,
  WalletAddressInfo,
  WalletVersion,
  broadcastExternalBoc,
  buildSignedExternalBoc,
  deriveKeyPair,
  fetchAddressBalance,
  fetchWalletSeqno,
  generateWalletMnemonic,
  getWalletAddressInfo,
  parseFriendlyDestination,
  validateWalletMnemonic,
} from './ton-wallet';
import { SignDataPayload, signDataPayload } from './tonconnect-crypto';
import {
  CONNECT_EVENT_ERROR_CODES,
  DAppManifest,
  ParsedConnectUrl,
  ProtocolError,
  SEND_TRANSACTION_ERROR_CODES,
  SIGN_DATA_ERROR_CODES,
  SendTransactionPayload,
  StoredSession,
  buildConnectEventError,
  buildConnectEventSuccess,
  buildDisconnectEvent,
  buildDisconnectResponse,
  checkAndAdvanceRpcId,
  fetchAndValidateManifest,
  parseConnectUrl,
  validateSendTransactionPayload,
  validateSignDataPayload,
} from './tonconnect-protocol';
import {
  DEFAULT_BRIDGE_URL,
  IncomingRpcEnvelope,
  TonConnectBridgeClient,
  sendEncryptedBridgeMessage,
} from './bridge';

declare class QRCode {
  constructor(el: HTMLElement, opts: { text: string; width: number; height: number });
}

const LS_WALLET = 'hw_wallet_v1';
const LS_SESSIONS = 'hw_tc_sessions_v2';
const LS_LAST_EVENT_ID = 'hw_tc_last_event_id_v2';

interface StoredWallet {
  saltB64: string;
  ivB64: string;
  cipherB64: string;
  address: string;
  version?: WalletVersion;
}

const $ = <T extends HTMLElement = HTMLElement>(id: string): T =>
  document.getElementById(id) as T;

function showView(id: string): void {
  ['view-onboarding', 'view-create', 'view-import', 'view-password', 'view-unlock', 'view-dashboard']
    .forEach((v) => $(v).classList.toggle('hidden', v !== id));
}

let toastHandle: number | undefined;
function toast(msg: string, ms = 3500): void {
  const t = $('toast');
  t.textContent = msg;
  t.classList.remove('hidden');
  clearTimeout(toastHandle);
  toastHandle = window.setTimeout(() => t.classList.add('hidden'), ms);
}

// ---------- Password-based mnemonic encryption (PBKDF2 + AES-GCM) ----------
async function deriveAesKey(password: string, salt: Uint8Array): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    'PBKDF2',
    false,
    ['deriveKey'],
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: salt as BufferSource, iterations: 200000, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

async function encryptMnemonic(password: string, mnemonicStr: string) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKey(password, salt);
  const cipherBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    new TextEncoder().encode(mnemonicStr),
  );
  return {
    saltB64: Buffer.from(salt).toString('base64'),
    ivB64: Buffer.from(iv).toString('base64'),
    cipherB64: Buffer.from(new Uint8Array(cipherBuf)).toString('base64'),
  };
}

async function decryptMnemonic(password: string, stored: StoredWallet): Promise<string> {
  const salt = new Uint8Array(Buffer.from(stored.saltB64, 'base64'));
  const iv = new Uint8Array(Buffer.from(stored.ivB64, 'base64'));
  const cipher = new Uint8Array(Buffer.from(stored.cipherB64, 'base64'));
  const key = await deriveAesKey(password, salt);
  const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipher);
  return new TextDecoder().decode(plainBuf);
}

// ---------- Runtime state ----------
let activeKeyPair: KeyPair | null = null;
let activeVersion: WalletVersion = DEFAULT_WALLET_VERSION;
let activeInfo: WalletAddressInfo | null = null;
let pendingMnemonic: string | null = null;
let pendingIncomingUrl: string | null = null;

const bridge = new TonConnectBridgeClient(
  DEFAULT_BRIDGE_URL,
  localStorage.getItem(LS_LAST_EVENT_ID),
);

function loadSessions(): StoredSession[] {
  try {
    const raw = localStorage.getItem(LS_SESSIONS);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function saveSessions(sessions: StoredSession[]): void {
  localStorage.setItem(LS_SESSIONS, JSON.stringify(sessions));
  renderSessionsList();
}

function setBridgeStatus(connected: boolean): void {
  const sessions = loadSessions();
  const dot = $('tc-status').querySelector('.status-dot');
  const txt = $('tc-status-text');
  if (sessions.length === 0) {
    if (dot) dot.className = 'status-dot off';
    txt.textContent = 'TON Connect: inactive';
  } else if (connected) {
    if (dot) dot.className = 'status-dot on';
    txt.textContent = `TON Connect: ${sessions.length} connected`;
  } else {
    if (dot) dot.className = 'status-dot off';
    txt.textContent = 'TON Connect: reconnecting...';
  }
}

function setActiveWallet(kp: KeyPair, version: WalletVersion): void {
  activeKeyPair = kp;
  activeVersion = version;
  activeInfo = getWalletAddressInfo(kp.publicKey, version);
}

function applyReturnStrategy(ret: string | null): void {
  if (!ret || ret === 'none') return;
  if (ret === 'back') {
    if (window.history.length > 1) window.history.back();
    return;
  }
  try {
    const u = new URL(ret);
    if (u.protocol === 'https:' || u.protocol === 'http:') {
      window.location.href = u.toString();
    }
  } catch {
    // ignore malformed custom return URL
  }
}

// ---------- Onboarding / Create / Import / Unlock ----------
$('btn-create').addEventListener('click', async () => {
  const words = await generateWalletMnemonic();
  pendingMnemonic = words.join(' ');
  const grid = $('mnemonic-display');
  grid.innerHTML = words.map((w, i) => `<div><span>${i + 1}.</span> <b>${w}</b></div>`).join('');
  showView('view-create');
});

$('btn-create-confirm').addEventListener('click', () => showView('view-password'));
$('btn-import').addEventListener('click', () => showView('view-import'));
$('btn-import-cancel').addEventListener('click', () => showView('view-onboarding'));

$('btn-import-confirm').addEventListener('click', async () => {
  const raw = ($('import-mnemonic') as HTMLTextAreaElement).value.trim();
  const words = raw.split(/\s+/);
  if (words.length !== 24) {
    toast('Please enter exactly 24 words.');
    return;
  }
  const valid = await validateWalletMnemonic(words);
  if (!valid) {
    toast('Invalid recovery phrase.');
    return;
  }
  pendingMnemonic = words.join(' ');
  showView('view-password');
});

$('btn-password-confirm').addEventListener('click', async () => {
  const p1 = ($('pw-input') as HTMLInputElement).value;
  const p2 = ($('pw-input-2') as HTMLInputElement).value;
  if (p1.length < 6) { toast('Password must be at least 6 characters.'); return; }
  if (p1 !== p2) { toast('Passwords do not match.'); return; }
  if (!pendingMnemonic) { toast('Missing recovery phrase.'); showView('view-onboarding'); return; }

  const kp = await deriveKeyPair(pendingMnemonic);
  const selectedVer = (($('wallet-version-select') as HTMLSelectElement | null)?.value as WalletVersion) || DEFAULT_WALLET_VERSION;
  setActiveWallet(kp, selectedVer);
  const enc = await encryptMnemonic(p1, pendingMnemonic);
  const stored: StoredWallet = {
    ...enc,
    address: activeInfo!.friendlyNonBounceable,
    version: selectedVer,
  };
  localStorage.setItem(LS_WALLET, JSON.stringify(stored));
  pendingMnemonic = null;
  ($('pw-input') as HTMLInputElement).value = '';
  ($('pw-input-2') as HTMLInputElement).value = '';
  toast('Wallet ready (' + selectedVer.toUpperCase() + ').');
  await enterDashboard();
});

$('btn-unlock').addEventListener('click', async () => {
  const pw = ($('unlock-pw-input') as HTMLInputElement).value;
  const raw = localStorage.getItem(LS_WALLET);
  if (!raw) { showView('view-onboarding'); return; }
  const stored = JSON.parse(raw) as StoredWallet;
  try {
    const mnemonic = await decryptMnemonic(pw, stored);
    const kp = await deriveKeyPair(mnemonic);
    setActiveWallet(kp, stored.version || DEFAULT_WALLET_VERSION);
    ($('unlock-pw-input') as HTMLInputElement).value = '';
    $('unlock-error').textContent = '';
    await enterDashboard();
  } catch {
    $('unlock-error').textContent = 'Incorrect password.';
  }
});

$('btn-lock').addEventListener('click', () => {
  bridge.close();
  activeKeyPair = null;
  activeInfo = null;
  showView('view-unlock');
});

// ---------- Dashboard ----------
async function enterDashboard(): Promise<void> {
  if (!activeInfo) return;
  showView('view-dashboard');
  const sel = $('dash-version-select') as HTMLSelectElement | null;
  if (sel) sel.value = activeVersion;

  renderAddressAndQr();
  refreshBalance();
  renderSessionsList();
  resubscribeBridge();

  if (pendingIncomingUrl) {
    const link = pendingIncomingUrl;
    pendingIncomingUrl = null;
    await handleConnectLink(link);
  }
}

function renderAddressAndQr(): void {
  if (!activeInfo) return;
  const addrStr = activeInfo.friendlyNonBounceable;
  $('address-display').textContent = addrStr;
  $('wallet-ver-badge').textContent = activeVersion === 'v5r1' ? 'W5 (v5r1)' : 'v4R2';
  $('qrcode').innerHTML = '';
  if (typeof QRCode !== 'undefined') {
    new QRCode($('qrcode'), { text: 'ton://transfer/' + addrStr, width: 176, height: 176 });
  }
}

const dashVerSel = $('dash-version-select') as HTMLSelectElement | null;
if (dashVerSel) {
  dashVerSel.addEventListener('change', () => {
    if (!activeKeyPair) return;
    const nextVer = dashVerSel.value as WalletVersion;
    setActiveWallet(activeKeyPair, nextVer);
    const raw = localStorage.getItem(LS_WALLET);
    if (raw) {
      const stored = JSON.parse(raw) as StoredWallet;
      stored.version = nextVer;
      stored.address = activeInfo!.friendlyNonBounceable;
      localStorage.setItem(LS_WALLET, JSON.stringify(stored));
    }
    renderAddressAndQr();
    refreshBalance();
    toast('Switched to ' + (nextVer === 'v5r1' ? 'W5 (v5r1)' : 'v4R2') + '. Existing dApp sessions keep their bound address.');
  });
}

$('address-display').addEventListener('click', () => {
  navigator.clipboard?.writeText($('address-display').textContent || '');
  toast('Address copied.');
});

$('btn-refresh').addEventListener('click', refreshBalance);

async function refreshBalance(): Promise<void> {
  if (!activeInfo) return;
  try {
    const nano = await fetchAddressBalance(activeInfo.friendlyNonBounceable);
    const ton = Number(nano) / 1e9;
    $('balance-amount').textContent = ton.toLocaleString('en-US', { maximumFractionDigits: 4 });
  } catch (e) {
    console.error('Balance fetch error', e);
    $('balance-amount').textContent = '–';
  }
}

// ---------- Multi-session list & disconnect ----------
function renderSessionsList(): void {
  const sessions = loadSessions();
  const card = $('connected-card');
  const container = $('connected-app-info');
  if (sessions.length === 0) {
    card.style.display = 'none';
    setBridgeStatus(false);
    return;
  }
  card.style.display = '';
  container.innerHTML = '';
  for (const s of sessions) {
    const row = document.createElement('div');
    row.className = 'session-row';
    const meta = document.createElement('div');
    meta.className = 'session-meta';
    const title = document.createElement('div');
    title.className = 'session-title';
    title.textContent = s.dappName || s.dappDomain;
    const sub = document.createElement('div');
    sub.className = 'session-sub';
    sub.textContent = `${s.dappDomain} · ${s.walletVersion.toUpperCase()}`;
    meta.appendChild(title);
    meta.appendChild(sub);

    const btn = document.createElement('button');
    btn.className = 'btn-danger btn-sm';
    btn.textContent = 'Disconnect';
    btn.addEventListener('click', () => disconnectSessionFromWallet(s.id));

    row.appendChild(meta);
    row.appendChild(btn);
    container.appendChild(row);
  }
}

async function disconnectSessionFromWallet(sessionId: string): Promise<void> {
  const sessions = loadSessions();
  const target = sessions.find((s) => s.id === sessionId);
  if (target) {
    try {
      const sc = new SessionCrypto({ publicKey: target.id, secretKey: target.secretKeyHex });
      const nextEventId = target.lastEventId + 1;
      await sendEncryptedBridgeMessage({
        sessionCrypto: sc,
        toPubHex: target.dappClientId,
        payload: buildDisconnectEvent(nextEventId),
        topic: 'disconnect',
      });
    } catch (e) {
      console.warn('Failed to send disconnect event to dApp', e);
    }
  }
  saveSessions(sessions.filter((s) => s.id !== sessionId));
  resubscribeBridge();
  toast('Disconnected.');
}

function resubscribeBridge(): void {
  const sessions = loadSessions();
  bridge.subscribe(
    sessions,
    (env) => { handleIncomingRpc(env); },
    (lastId) => { localStorage.setItem(LS_LAST_EVENT_ID, lastId); },
    (ok) => setBridgeStatus(ok),
  );
}

// ---------- Connect flow (Universal Link + tc:// Deeplink) ----------
$('btn-tc-connect').addEventListener('click', async () => {
  const input = $('tc-link-input') as HTMLTextAreaElement;
  const link = input.value.trim();
  if (!link) return;
  input.value = '';
  await handleConnectLink(link);
});

interface PendingConnect {
  parsed: ParsedConnectUrl;
  manifest: DAppManifest;
  domain: string;
}
let pendingConnect: PendingConnect | null = null;

async function handleConnectLink(rawUrl: string): Promise<void> {
  let parsed: ParsedConnectUrl;
  try {
    parsed = parseConnectUrl(rawUrl);
  } catch (e) {
    const msg = e instanceof Error ? e.message : 'Invalid TON Connect link';
    toast(msg);
    return;
  }

  let manifest: DAppManifest;
  let domain: string;
  try {
    const res = await fetchAndValidateManifest(parsed.connectRequest.manifestUrl);
    manifest = res.manifest;
    domain = res.domain;
  } catch (e) {
    const code = e instanceof ProtocolError ? e.code : CONNECT_EVENT_ERROR_CODES.MANIFEST_NOT_FOUND_ERROR;
    const message = code === CONNECT_EVENT_ERROR_CODES.MANIFEST_NOT_FOUND_ERROR
      ? 'App manifest not found'
      : code === CONNECT_EVENT_ERROR_CODES.MANIFEST_CONTENT_ERROR
        ? 'App manifest content error'
        : e instanceof Error ? e.message : 'Manifest error';
    try {
      const sc = new SessionCrypto();
      await sendEncryptedBridgeMessage({
        sessionCrypto: sc,
        toPubHex: parsed.dappClientId,
        payload: buildConnectEventError(1, code, message),
        traceId: parsed.traceId,
      });
    } catch { /* best effort */ }
    toast('Manifest error: ' + message);
    applyReturnStrategy(parsed.ret);
    return;
  }

  pendingConnect = { parsed, manifest, domain };
  const hasProof = parsed.connectRequest.items.some((i) => i.name === 'ton_proof');
  $('connect-origin').textContent = `${manifest.name} (${domain})${hasProof ? ' · requests ownership proof (ton_proof)' : ''}`;
  const iconEl = $('connect-icon') as HTMLImageElement | null;
  if (iconEl) {
    iconEl.src = manifest.iconUrl;
    iconEl.style.display = 'block';
    iconEl.onerror = () => { iconEl.style.display = 'none'; };
  }
  $('modal-connect').classList.remove('hidden');
}

$('btn-connect-reject').addEventListener('click', async () => {
  $('modal-connect').classList.add('hidden');
  if (!pendingConnect) return;
  const { parsed } = pendingConnect;
  pendingConnect = null;
  try {
    const sc = new SessionCrypto();
    await sendEncryptedBridgeMessage({
      sessionCrypto: sc,
      toPubHex: parsed.dappClientId,
      payload: buildConnectEventError(1, CONNECT_EVENT_ERROR_CODES.USER_REJECTS_ERROR, 'User declined the connection'),
      traceId: parsed.traceId,
    });
  } catch (e) {
    console.warn('Failed to send connect_error', e);
  }
  applyReturnStrategy(parsed.ret);
});

$('btn-connect-approve').addEventListener('click', async () => {
  $('modal-connect').classList.add('hidden');
  if (!pendingConnect || !activeKeyPair || !activeInfo) return;
  const { parsed, manifest, domain } = pendingConnect;
  pendingConnect = null;

  const sc = new SessionCrypto();
  const kpStr = sc.stringifyKeypair();
  const eventId = 1;

  try {
    const event = buildConnectEventSuccess({
      eventId,
      connectRequest: parsed.connectRequest,
      walletInfo: activeInfo,
      secretKey: activeKeyPair.secretKey,
      domain,
      network: MAINNET_NETWORK_ID,
    });

    await sendEncryptedBridgeMessage({
      sessionCrypto: sc,
      toPubHex: parsed.dappClientId,
      payload: event,
      traceId: parsed.traceId,
    });

    const newSession: StoredSession = {
      id: kpStr.publicKey,
      secretKeyHex: kpStr.secretKey,
      dappClientId: parsed.dappClientId,
      dappName: manifest.name,
      dappUrl: manifest.url,
      dappDomain: domain,
      dappIconUrl: manifest.iconUrl,
      manifestUrl: parsed.connectRequest.manifestUrl,
      walletAddressRaw: activeInfo.raw,
      walletVersion: activeVersion,
      network: MAINNET_NETWORK_ID,
      lastRpcId: null,
      lastEventId: eventId,
      createdAt: Date.now(),
    };

    const sessions = loadSessions().filter((s) => s.dappClientId !== parsed.dappClientId);
    sessions.push(newSession);
    saveSessions(sessions);
    resubscribeBridge();
    toast('Connected to ' + manifest.name);
    applyReturnStrategy(parsed.ret);
  } catch (e) {
    const code = e instanceof ProtocolError ? e.code : CONNECT_EVENT_ERROR_CODES.UNKNOWN_ERROR;
    const msg = e instanceof Error ? e.message : 'Connection failed';
    try {
      await sendEncryptedBridgeMessage({
        sessionCrypto: sc,
        toPubHex: parsed.dappClientId,
        payload: buildConnectEventError(eventId, code, msg),
        traceId: parsed.traceId,
      });
    } catch { /* best effort */ }
    toast('Connection failed: ' + msg);
  }
});

// ---------- Incoming RPC Dispatcher ----------
interface PendingTx {
  env: IncomingRpcEnvelope;
  payload: SendTransactionPayload;
}
interface PendingSignData {
  env: IncomingRpcEnvelope;
  payload: SignDataPayload;
}

let pendingTx: PendingTx | null = null;
let pendingSignData: PendingSignData | null = null;

async function sendRpcReply(env: IncomingRpcEnvelope, reply: unknown): Promise<void> {
  const sc = new SessionCrypto({
    publicKey: env.session.id,
    secretKey: env.session.secretKeyHex,
  });
  await sendEncryptedBridgeMessage({
    sessionCrypto: sc,
    toPubHex: env.from,
    payload: reply,
    traceId: env.traceId,
  });
}

async function handleIncomingRpc(env: IncomingRpcEnvelope): Promise<void> {
  const { rpc, session } = env;

  // Enforce strictly increasing AppRequest.id per spec/rpc.md
  const sessions = loadSessions();
  const liveSession = sessions.find((s) => s.id === session.id);
  if (!liveSession) {
    await sendRpcReply(env, { error: { code: 100, message: 'Unknown app session' }, id: rpc.id });
    return;
  }
  if (!checkAndAdvanceRpcId(liveSession, rpc.id)) {
    await sendRpcReply(env, { error: { code: 1, message: 'Non-monotonic RPC request id' }, id: rpc.id });
    return;
  }
  saveSessions(sessions);

  if (rpc.method === 'disconnect') {
    // Per spec/rpc.md: acknowledge with { result: {}, id } and DO NOT emit disconnect event back
    await sendRpcReply(env, buildDisconnectResponse(rpc.id));
    saveSessions(loadSessions().filter((s) => s.id !== session.id));
    resubscribeBridge();
    toast(`${session.dappName} disconnected.`);
    return;
  }

  if (!activeKeyPair || !activeInfo) {
    await sendRpcReply(env, { error: { code: 0, message: 'Wallet is locked' }, id: rpc.id });
    return;
  }

  // Ensure bound account for this session matches active wallet (per spec/connect.md)
  const sessionWalletInfo = getWalletAddressInfo(activeKeyPair.publicKey, session.walletVersion);
  if (sessionWalletInfo.raw !== session.walletAddressRaw) {
    await sendRpcReply(env, {
      error: { code: 1, message: 'Connected account does not match active wallet' },
      id: rpc.id,
    });
    return;
  }

  if (rpc.method === 'sendTransaction') {
    try {
      const payload = validateSendTransactionPayload(
        rpc.params?.[0] ?? '',
        session.network,
        sessionWalletInfo.address,
        sessionWalletInfo.maxMessages,
      );
      const totalAmount = (payload.messages || []).reduce((sum, m) => sum + BigInt(m.amount), 0n);
      const balance = await fetchAddressBalance(sessionWalletInfo.friendlyNonBounceable);
      if (totalAmount > balance) {
        throw new ProtocolError(SEND_TRANSACTION_ERROR_CODES.BAD_REQUEST_ERROR, 'Insufficient balance');
      }
      pendingTx = { env, payload };
      renderTxModal(session, payload);
    } catch (e) {
      const code = e instanceof ProtocolError ? e.code : SEND_TRANSACTION_ERROR_CODES.BAD_REQUEST_ERROR;
      const msg = e instanceof Error ? e.message : 'Invalid transaction request';
      await sendRpcReply(env, { error: { code, message: msg }, id: rpc.id });
      toast('Rejected invalid tx: ' + msg);
    }
    return;
  }

  if (rpc.method === 'signData') {
    try {
      const payload = validateSignDataPayload(
        rpc.params?.[0] ?? '',
        session.network,
        sessionWalletInfo.address,
      );
      pendingSignData = { env, payload };
      renderSignDataModal(session, payload);
    } catch (e) {
      const code = e instanceof ProtocolError ? e.code : SIGN_DATA_ERROR_CODES.BAD_REQUEST_ERROR;
      const msg = e instanceof Error ? e.message : 'Invalid signData request';
      await sendRpcReply(env, { error: { code, message: msg }, id: rpc.id });
      toast('Rejected invalid signData: ' + msg);
    }
    return;
  }

  await sendRpcReply(env, {
    error: { code: 400, message: `Method "${rpc.method}" not supported` },
    id: rpc.id,
  });
}

// ---------- Transaction Confirmation Modal ----------
function renderTxModal(session: StoredSession, payload: SendTransactionPayload): void {
  $('tx-origin').textContent = `${session.dappName} (${session.dappDomain})`;
  const msgs = payload.messages || [];
  let html = '';
  for (let i = 0; i < msgs.length; i++) {
    const m = msgs[i];
    const { isBounceable } = parseFriendlyDestination(m.address);
    const amountTon = (Number(m.amount) / 1e9).toLocaleString('en-US', { maximumFractionDigits: 6 });
    html += `<div class="tx-row"><span>Recipient ${msgs.length > 1 ? i + 1 : ''}</span><span style="word-break:break-all">${m.address}</span></div>`;
    html += `<div class="tx-row"><span>Amount</span><span>${amountTon} TON (${isBounceable ? 'bounceable' : 'non-bounceable'})</span></div>`;
    if (m.payload) {
      html += `<div class="tx-row"><span>Payload BoC</span><span>present (${m.payload.length} b64 chars)</span></div>`;
    }
    if (m.stateInit) {
      html += `<div class="tx-row"><span>StateInit</span><span>contract deploy attached</span></div>`;
    }
  }
  $('tx-details').innerHTML = html;
  $('modal-tx').classList.remove('hidden');
}

$('btn-tx-reject').addEventListener('click', async () => {
  $('modal-tx').classList.add('hidden');
  if (!pendingTx) return;
  const { env } = pendingTx;
  pendingTx = null;
  await sendRpcReply(env, {
    error: { code: SEND_TRANSACTION_ERROR_CODES.USER_REJECTS_ERROR, message: 'User declined the transaction' },
    id: env.rpc.id,
  });
});

$('btn-tx-approve').addEventListener('click', async () => {
  $('modal-tx').classList.add('hidden');
  if (!pendingTx || !activeKeyPair) return;
  const { env, payload } = pendingTx;
  pendingTx = null;

  try {
    const version = env.session.walletVersion;
    const info = getWalletAddressInfo(activeKeyPair.publicKey, version);
    const { seqno, isDeployed } = await fetchWalletSeqno(info.friendlyNonBounceable);
    if (payload.valid_until !== undefined && payload.valid_until < Math.floor(Date.now() / 1000)) {
      throw new ProtocolError(SEND_TRANSACTION_ERROR_CODES.BAD_REQUEST_ERROR, 'Transaction request has expired');
    }
    const bocBase64 = buildSignedExternalBoc({
      keyPair: activeKeyPair,
      version,
      seqno,
      messages: payload.messages!,
      timeout: payload.valid_until,
      includeStateInit: !isDeployed,
    });
    await broadcastExternalBoc(bocBase64);
    await sendRpcReply(env, { result: bocBase64, id: env.rpc.id });
    toast('Transaction sent.');
    refreshBalance();
  } catch (e) {
    console.error('Transaction failed', e);
    await sendRpcReply(env, {
      error: { code: e instanceof ProtocolError ? e.code : SEND_TRANSACTION_ERROR_CODES.UNKNOWN_ERROR, message: e instanceof Error ? e.message : String(e) },
      id: env.rpc.id,
    });
    toast('Transaction failed: ' + (e instanceof Error ? e.message : String(e)));
  }
});

// ---------- SignData Confirmation Modal ----------
function renderSignDataModal(session: StoredSession, payload: SignDataPayload): void {
  $('sd-origin').textContent = `${session.dappName} (${session.dappDomain})`;
  const box = $('sd-details');
  const warn = $('sd-warning');
  if (payload.type === 'text') {
    warn.classList.add('hidden');
    box.className = 'sd-box sd-mono';
    box.textContent = payload.text;
  } else if (payload.type === 'binary') {
    warn.classList.remove('hidden');
    warn.textContent = 'Warning: Binary content is opaque and cannot be verified. Only sign if you trust this application.';
    const hexPreview = Buffer.from(payload.bytes, 'base64').toString('hex');
    box.className = 'sd-box sd-mono';
    box.textContent = `[binary ${hexPreview.length / 2} bytes]\n${hexPreview}`;
  } else {
    warn.classList.remove('hidden');
    warn.textContent = 'Warning: Cell content is not decoded. Verify the schema and trust the requesting application before signing.';
    box.className = 'sd-box sd-mono';
    box.textContent = `Schema: ${payload.schema}\nCell (b64): ${payload.cell}`;
  }
  $('modal-signdata').classList.remove('hidden');
}

$('btn-sd-reject').addEventListener('click', async () => {
  $('modal-signdata').classList.add('hidden');
  if (!pendingSignData) return;
  const { env } = pendingSignData;
  pendingSignData = null;
  await sendRpcReply(env, {
    error: { code: SIGN_DATA_ERROR_CODES.USER_REJECTS_ERROR, message: 'User declined the request' },
    id: env.rpc.id,
  });
});

$('btn-sd-approve').addEventListener('click', async () => {
  $('modal-signdata').classList.add('hidden');
  if (!pendingSignData || !activeKeyPair) return;
  const { env, payload } = pendingSignData;
  pendingSignData = null;

  try {
    const info = getWalletAddressInfo(activeKeyPair.publicKey, env.session.walletVersion);
    const result = signDataPayload({
      address: info.address,
      secretKey: activeKeyPair.secretKey,
      domain: env.session.dappDomain,
      payload,
    });
    await sendRpcReply(env, { result, id: env.rpc.id });
    toast('Data signed.');
  } catch (e) {
    console.error('signData failed', e);
    await sendRpcReply(env, {
      error: { code: SIGN_DATA_ERROR_CODES.UNKNOWN_ERROR, message: e instanceof Error ? e.message : String(e) },
      id: env.rpc.id,
    });
    toast('Sign data failed.');
  }
});

// ---------- Boot ----------
(function boot() {
  const params = new URLSearchParams(window.location.search);
  if (params.has('v') && params.has('id') && params.has('r')) {
    pendingIncomingUrl = window.location.href;
    history.replaceState({}, '', window.location.pathname);
  }
  if (localStorage.getItem(LS_WALLET)) {
    showView('view-unlock');
  } else {
    showView('view-onboarding');
  }
})();

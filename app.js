/* Herák Wallet — minimal self-custody TON web wallet with TON Connect (SSE bridge) support.
 * Built on TonWeb (https://github.com/toncenter/tonweb) + tweetnacl for the TON Connect
 * session encryption layer, per the TON Connect protocol spec:
 * https://github.com/ton-blockchain/ton-connect/tree/main/spec
 *
 * SECURITY NOTE: this is an MVP. The mnemonic is encrypted with a password (PBKDF2 + AES-GCM)
 * and kept only in this browser's localStorage — it never leaves the device. There has been
 * no external security audit. Do not store significant funds until you've reviewed the code.
 */

const BRIDGE_URL = 'https://connect.ton.org/bridge';
const TONCENTER_API = 'https://toncenter.com/api/v2';
const NETWORK = '-239'; // mainnet, per TON Connect CHAIN enum

const LS_WALLET = 'hw_wallet_v1';       // { saltB64, ivB64, cipherB64, address }
const LS_SESSION = 'hw_tc_session_v1';  // { dappPubHex, walletSessionPubHex, walletSessionSecHex, dappName, dappUrl }

// ---------- tiny DOM helpers ----------
const $ = (id) => document.getElementById(id);
function showView(id) {
  ['view-onboarding','view-create','view-import','view-password','view-unlock','view-dashboard']
    .forEach(v => $(v).classList.toggle('hidden', v !== id));
}
function toast(msg, ms = 3200) {
  const t = $('toast');
  t.textContent = msg;
  t.classList.remove('hidden');
  clearTimeout(toast._h);
  toast._h = setTimeout(() => t.classList.add('hidden'), ms);
}

// ---------- byte / encoding helpers ----------
function bytesToHex(bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}
function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}
function bytesToBase64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}
function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function base64ToBase64Url(s) { return s.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
function base64UrlToBase64(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  return s;
}
function concatBytes(...arrs) {
  const len = arrs.reduce((n, a) => n + a.length, 0);
  const out = new Uint8Array(len);
  let off = 0;
  for (const a of arrs) { out.set(a, off); off += a.length; }
  return out;
}
async function sha256(bytes) {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return new Uint8Array(digest);
}

// ---------- password-based encryption of the mnemonic ----------
async function deriveAesKey(password, saltBytes) {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: saltBytes, iterations: 200000, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}
async function encryptMnemonic(password, mnemonicStr) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKey(password, salt);
  const enc = new TextEncoder().encode(mnemonicStr);
  const cipherBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc);
  return {
    saltB64: bytesToBase64(salt),
    ivB64: bytesToBase64(iv),
    cipherB64: bytesToBase64(new Uint8Array(cipherBuf)),
  };
}
async function decryptMnemonic(password, stored) {
  const salt = base64ToBytes(stored.saltB64);
  const iv = base64ToBytes(stored.ivB64);
  const key = await deriveAesKey(password, salt);
  const cipher = base64ToBytes(stored.cipherB64);
  const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipher);
  return new TextDecoder().decode(plainBuf);
}

// ---------- wallet state ----------
let tonweb = null;
let walletContract = null;
let keyPair = null;      // { publicKey: 32B, secretKey: 64B (nacl sign format) }
let walletAddress = null; // TonWeb.utils.Address
let pendingMnemonic = null; // held between create-flow steps, before password is set
let tcSession = loadSession();
let sseSource = null;

function initTonweb() {
  tonweb = new TonWeb(new TonWeb.HttpProvider(TONCENTER_API + '/jsonRPC'));
}

async function keyPairFromMnemonic(mnemonicStr) {
  const words = mnemonicStr.trim().split(/\s+/);
  const kp = await TonWeb.mnemonic.mnemonicToKeyPair(words);
  // Normalize secretKey to the 64-byte nacl "sign" format (seed||pubkey) used for signatures.
  if (kp.secretKey.length === 32) {
    const full = nacl.sign.keyPair.fromSeed(kp.secretKey);
    return { publicKey: full.publicKey, secretKey: full.secretKey };
  }
  return kp;
}

function walletFromKeyPair(kp) {
  const contract = new TonWeb.Wallets.all.v4R2(tonweb.provider, { publicKey: kp.publicKey });
  return contract;
}

async function setActiveWallet(kp) {
  keyPair = kp;
  walletContract = walletFromKeyPair(kp);
  walletAddress = await walletContract.getAddress();
}

// ---------- onboarding / create / import ----------
$('btn-create').addEventListener('click', async () => {
  const words = await TonWeb.mnemonic.generateMnemonic();
  pendingMnemonic = words.join(' ');
  const grid = $('mnemonic-display');
  grid.innerHTML = words.map((w, i) => `<div><span>${i + 1}.</span> <b>${w}</b></div>`).join('');
  showView('view-create');
});

$('btn-create-confirm').addEventListener('click', () => {
  showView('view-password');
});

$('btn-import').addEventListener('click', () => showView('view-import'));
$('btn-import-cancel').addEventListener('click', () => showView('view-onboarding'));

$('btn-import-confirm').addEventListener('click', async () => {
  const raw = $('import-mnemonic').value.trim();
  const words = raw.split(/\s+/);
  if (words.length !== 24) {
    toast('Please enter exactly 24 words.');
    return;
  }
  try {
    const valid = await TonWeb.mnemonic.validateMnemonic(words);
    if (!valid) { toast('Invalid recovery phrase.'); return; }
  } catch (e) { /* some versions lack validateMnemonic edge cases — continue best-effort */ }
  pendingMnemonic = words.join(' ');
  showView('view-password');
});

$('btn-password-confirm').addEventListener('click', async () => {
  const p1 = $('pw-input').value;
  const p2 = $('pw-input-2').value;
  if (p1.length < 6) { toast('Password must be at least 6 characters.'); return; }
  if (p1 !== p2) { toast('Passwords do not match.'); return; }
  if (!pendingMnemonic) { toast('Missing recovery phrase. Please try again.'); showView('view-onboarding'); return; }

  const kp = await keyPairFromMnemonic(pendingMnemonic);
  await setActiveWallet(kp);
  const stored = await encryptMnemonic(p1, pendingMnemonic);
  stored.address = walletAddress.toString(true, true, true);
  localStorage.setItem(LS_WALLET, JSON.stringify(stored));
  pendingMnemonic = null;
  $('pw-input').value = ''; $('pw-input-2').value = '';
  toast('Wallet created.');
  enterDashboard();
});

// ---------- unlock ----------
$('btn-unlock').addEventListener('click', async () => {
  const pw = $('unlock-pw-input').value;
  const stored = JSON.parse(localStorage.getItem(LS_WALLET));
  try {
    const mnemonic = await decryptMnemonic(pw, stored);
    const kp = await keyPairFromMnemonic(mnemonic);
    await setActiveWallet(kp);
    $('unlock-pw-input').value = '';
    $('unlock-error').textContent = '';
    enterDashboard();
  } catch (e) {
    $('unlock-error').textContent = 'Incorrect password.';
  }
});

$('btn-lock').addEventListener('click', () => {
  keyPair = null; walletContract = null; walletAddress = null;
  showView('view-unlock');
});

// ---------- dashboard ----------
async function enterDashboard() {
  showView('view-dashboard');
  const addrStr = walletAddress.toString(true, true, true);
  $('address-display').textContent = addrStr;
  $('qrcode').innerHTML = '';
  new QRCode($('qrcode'), { text: 'ton://transfer/' + addrStr, width: 176, height: 176 });
  refreshBalance();
  updateConnectedCard();
  if (tcSession) resumeBridgeSession();
  await maybeHandleIncomingLink();
}

$('address-display').addEventListener('click', () => {
  navigator.clipboard?.writeText($('address-display').textContent);
  toast('Address copied.');
});

$('btn-refresh').addEventListener('click', refreshBalance);

async function refreshBalance() {
  try {
    const addrStr = walletAddress.toString(true, true, true);
    const res = await fetch(`${TONCENTER_API}/getAddressBalance?address=${encodeURIComponent(addrStr)}`);
    const data = await res.json();
    if (data.ok) {
      const ton = Number(data.result) / 1e9;
      $('balance-amount').textContent = ton.toLocaleString('en-US', { maximumFractionDigits: 4 });
    } else {
      $('balance-amount').textContent = '0';
    }
  } catch (e) {
    console.error(e);
  }
}

// ================= TON CONNECT =================

function loadSession() {
  try {
    const raw = localStorage.getItem(LS_SESSION);
    return raw ? JSON.parse(raw) : null;
  } catch (e) { return null; }
}
function saveSession(s) {
  tcSession = s;
  if (s) localStorage.setItem(LS_SESSION, JSON.stringify(s));
  else localStorage.removeItem(LS_SESSION);
  updateConnectedCard();
}

function updateConnectedCard() {
  const card = $('connected-card');
  if (tcSession) {
    card.style.display = '';
    $('connected-app-info').textContent = (tcSession.dappName || tcSession.dappUrl || tcSession.dappPubHex);
    $('tc-status-text').textContent = 'TON Connect: connected';
    $('tc-status').querySelector('.status-dot').className = 'status-dot on';
  } else {
    card.style.display = 'none';
    $('tc-status-text').textContent = 'TON Connect: inactive';
    $('tc-status').querySelector('.status-dot').className = 'status-dot off';
  }
}

$('btn-disconnect').addEventListener('click', () => {
  closeBridge();
  saveSession(null);
  toast('Disconnected.');
});

function closeBridge() {
  if (sseSource) { sseSource.close(); sseSource = null; }
}

// --- parse a pending TON Connect universal link, either from the page URL or pasted by the user ---
async function maybeHandleIncomingLink() {
  const params = new URLSearchParams(window.location.search);
  if (params.has('v') && params.has('id') && params.has('r')) {
    await handleConnectLink(window.location.href);
    // clean the URL so a refresh doesn't re-trigger it
    history.replaceState({}, '', window.location.pathname);
  }
}

$('btn-tc-connect').addEventListener('click', async () => {
  const link = $('tc-link-input').value.trim();
  if (!link) return;
  await handleConnectLink(link);
  $('tc-link-input').value = '';
});

let pendingConnect = null; // { dappPubHex, connectRequest, retUrl }

async function handleConnectLink(url) {
  try {
    const u = new URL(url);
    const p = u.searchParams;
    const version = p.get('v');
    if (version !== '2') { toast('Unsupported TON Connect version (' + version + ').'); return; }
    const dappPubHex = p.get('id');
    let rawR = p.get('r');
    let connectRequest;
    try {
      connectRequest = JSON.parse(decodeURIComponent(rawR));
    } catch (e) {
      // fall back: some senders base64url-encode the JSON
      connectRequest = JSON.parse(new TextDecoder().decode(base64ToBytes(base64UrlToBase64(rawR))));
    }
    pendingConnect = { dappPubHex, connectRequest, retUrl: p.get('ret') };

    let originLabel = connectRequest.manifestUrl || 'unknown dApp';
    try {
      const manifestRes = await fetch(connectRequest.manifestUrl, { mode: 'cors' });
      const manifest = await manifestRes.json();
      if (manifest.name) originLabel = manifest.name + '  —  ' + connectRequest.manifestUrl;
      pendingConnect.manifest = manifest;
    } catch (e) { /* manifest fetch can fail due to CORS — show raw URL instead */ }

    $('connect-origin').textContent = originLabel;
    $('modal-connect').classList.remove('hidden');
  } catch (e) {
    console.error(e);
    toast('Invalid TON Connect link.');
  }
}

$('btn-connect-reject').addEventListener('click', () => {
  $('modal-connect').classList.add('hidden');
  pendingConnect = null;
});

$('btn-connect-approve').addEventListener('click', async () => {
  $('modal-connect').classList.add('hidden');
  if (!pendingConnect) return;
  try {
    await approveConnect(pendingConnect);
  } catch (e) {
    console.error(e);
    toast('Connection failed: ' + e.message);
  }
  pendingConnect = null;
});

async function buildTonAddrItem() {
  const addrStr = walletAddress.toString(true, true, true);
  const stateInitCell = await walletContract.createStateInit();
  const stateInitBoc = await stateInitCell.stateInit.toBoc(false);
  return {
    name: 'ton_addr',
    address: walletAddress.toString(false, true, true), // raw form workchain:hex, no bounce/url flags
    network: NETWORK,
    publicKey: bytesToHex(keyPair.publicKey),
    walletStateInit: bytesToBase64(stateInitBoc),
  };
}

async function buildTonProofItem(proofRequest, domain) {
  try {
    const payload = proofRequest.payload || '';
    const timestamp = Math.floor(Date.now() / 1000);
    const addr = walletAddress;
    const wcBuf = new ArrayBuffer(4);
    new DataView(wcBuf).setInt32(0, addr.wc, false);
    const hashBytes = addr.hashPart;
    const domainBytes = new TextEncoder().encode(domain);
    const domainLenBuf = new ArrayBuffer(4);
    new DataView(domainLenBuf).setUint32(0, domainBytes.length, true);
    const tsBuf = new ArrayBuffer(8);
    new DataView(tsBuf).setBigUint64(0, BigInt(timestamp), true);
    const payloadBytes = new TextEncoder().encode(payload);

    const msg = concatBytes(
      new TextEncoder().encode('ton-proof-item-v2/'),
      new Uint8Array(wcBuf), hashBytes,
      new Uint8Array(domainLenBuf), domainBytes,
      new Uint8Array(tsBuf), payloadBytes
    );
    const msgHash = await sha256(msg);
    const fullMsg = concatBytes(new Uint8Array([0xff, 0xff]), new TextEncoder().encode('ton-connect'), msgHash);
    const fullHash = await sha256(fullMsg);
    const signature = nacl.sign.detached(fullHash, keyPair.secretKey);

    return {
      name: 'ton_proof',
      proof: {
        timestamp,
        domain: { lengthBytes: domainBytes.length, value: domain },
        signature: bytesToBase64(signature),
        payload,
      },
    };
  } catch (e) {
    console.warn('ton_proof build failed, continuing without it', e);
    return null;
  }
}

async function approveConnect(pending) {
  const { dappPubHex, connectRequest } = pending;
  const items = [];
  items.push(await buildTonAddrItem());
  const proofReq = (connectRequest.items || []).find(i => i.name === 'ton_proof');
  if (proofReq) {
    const domain = new URL(connectRequest.manifestUrl).host;
    const proofItem = await buildTonProofItem(proofReq, domain);
    if (proofItem) items.push(proofItem);
  }

  const sessionKeyPair = nacl.box.keyPair();
  const payload = {
    event: 'connect',
    id: Date.now(),
    payload: {
      items,
      device: {
        platform: 'browser',
        appName: 'herak-wallet',
        appVersion: '1.0.0',
        maxProtocolVersion: 2,
        features: [{ name: 'SendTransaction', maxMessages: 4 }],
      },
    },
  };

  await sendBridgeMessage(sessionKeyPair, dappPubHex, payload);

  saveSession({
    dappPubHex,
    walletSessionPubHex: bytesToHex(sessionKeyPair.publicKey),
    walletSessionSecHex: bytesToHex(sessionKeyPair.secretKey),
    dappName: pending.manifest?.name || null,
    dappUrl: connectRequest.manifestUrl,
  });

  openBridgeSubscription(sessionKeyPair, dappPubHex);
  toast('Connected to ' + (pending.manifest?.name || connectRequest.manifestUrl));
}

function resumeBridgeSession() {
  if (!tcSession) return;
  const sessionKeyPair = {
    publicKey: hexToBytes(tcSession.walletSessionPubHex),
    secretKey: hexToBytes(tcSession.walletSessionSecHex),
  };
  openBridgeSubscription(sessionKeyPair, tcSession.dappPubHex);
}

function openBridgeSubscription(sessionKeyPair, dappPubHex) {
  closeBridge();
  const clientId = bytesToHex(sessionKeyPair.publicKey);
  const url = `${BRIDGE_URL}/events?client_id=${clientId}`;
  sseSource = new EventSource(url);
  sseSource.onmessage = async (ev) => {
    try {
      const data = JSON.parse(ev.data);
      if (!data.message) return;
      const envelope = base64ToBytes(data.message);
      const nonce = envelope.slice(0, 24);
      const ciphertext = envelope.slice(24);
      const fromPub = hexToBytes(data.from);
      const plainBytes = nacl.box.open(ciphertext, nonce, fromPub, sessionKeyPair.secretKey);
      if (!plainBytes) { console.warn('failed to decrypt incoming bridge message'); return; }
      const rpc = JSON.parse(new TextDecoder().decode(plainBytes));
      await handleRpcRequest(rpc, sessionKeyPair, data.from);
    } catch (e) {
      console.error('bridge message handling error', e);
    }
  };
  sseSource.onerror = (e) => {
    console.warn('bridge SSE error', e);
  };
}

async function sendBridgeMessage(sessionKeyPair, toPubHex, jsonPayload) {
  const nonce = nacl.randomBytes(24);
  const plain = new TextEncoder().encode(JSON.stringify(jsonPayload));
  const toPub = hexToBytes(toPubHex);
  const ciphertext = nacl.box(plain, nonce, toPub, sessionKeyPair.secretKey);
  const envelope = bytesToBase64(concatBytes(nonce, ciphertext));
  const clientId = bytesToHex(sessionKeyPair.publicKey);
  const url = `${BRIDGE_URL}/message?client_id=${clientId}&to=${toPubHex}&ttl=300`;
  await fetch(url, { method: 'POST', body: envelope });
}

let pendingTx = null; // { rpc, sessionKeyPair, fromPubHex }

async function handleRpcRequest(rpc, sessionKeyPair, fromPubHex) {
  if (rpc.method === 'disconnect') {
    closeBridge();
    saveSession(null);
    toast('dApp disconnected.');
    return;
  }
  if (rpc.method === 'sendTransaction') {
    const txRequest = JSON.parse(rpc.params[0]);
    pendingTx = { rpc, sessionKeyPair, fromPubHex, txRequest };
    renderTxModal(txRequest);
    return;
  }
  // unsupported method
  await sendBridgeMessage(sessionKeyPair, fromPubHex, {
    error: { code: 400, message: 'Method not supported' }, id: rpc.id,
  });
}

function renderTxModal(txRequest) {
  $('tx-origin').textContent = tcSession?.dappName || tcSession?.dappUrl || '';
  const msgs = txRequest.messages || [];
  let html = '';
  msgs.forEach((m, i) => {
    const amountTon = (Number(m.amount) / 1e9).toLocaleString('en-US', { maximumFractionDigits: 4 });
    html += `<div class="tx-row"><span>Recipient ${msgs.length > 1 ? (i + 1) : ''}</span><span>${m.address}</span></div>`;
    html += `<div class="tx-row"><span>Amount</span><span>${amountTon} TON</span></div>`;
  });
  $('tx-details').innerHTML = html;
  $('modal-tx').classList.remove('hidden');
}

$('btn-tx-reject').addEventListener('click', async () => {
  $('modal-tx').classList.add('hidden');
  if (!pendingTx) return;
  await sendBridgeMessage(pendingTx.sessionKeyPair, pendingTx.fromPubHex, {
    error: { code: 300, message: 'User declined' }, id: pendingTx.rpc.id,
  });
  pendingTx = null;
});

$('btn-tx-approve').addEventListener('click', async () => {
  $('modal-tx').classList.add('hidden');
  if (!pendingTx) return;
  const { rpc, sessionKeyPair, fromPubHex, txRequest } = pendingTx;
  pendingTx = null;
  try {
    // Messages are sent sequentially (one external message per item) rather than as a single
    // atomic multi-output wallet transaction — simpler and robust for an MVP, at the cost of
    // atomicity across multiple messages in one request.
    let lastBoc = null;
    for (const m of txRequest.messages) {
      const seqno = (await walletContract.methods.seqno().call()) || 0;
      const params = {
        secretKey: keyPair.secretKey,
        toAddress: m.address,
        amount: m.amount, // already nanotons per TON Connect spec
        seqno,
        sendMode: 3,
      };
      if (m.payload) {
        params.payload = TonWeb.boc.Cell.oneFromBoc(base64ToBytes(m.payload));
      }
      if (m.stateInit) {
        params.stateInit = TonWeb.boc.Cell.oneFromBoc(base64ToBytes(m.stateInit));
      }
      const transfer = walletContract.methods.transfer(params);
      const res = await transfer.send();
      lastBoc = res;
      await new Promise(r => setTimeout(r, 1200)); // let seqno advance on-chain before next message
    }
    await sendBridgeMessage(sessionKeyPair, fromPubHex, {
      result: lastBoc ? bytesToBase64(new Uint8Array(Object.values(lastBoc.message || lastBoc))) : 'ok',
      id: rpc.id,
    });
    toast('Transaction sent.');
    refreshBalance();
  } catch (e) {
    console.error(e);
    await sendBridgeMessage(sessionKeyPair, fromPubHex, {
      error: { code: 0, message: String(e.message || e) }, id: rpc.id,
    });
    toast('Transakcia zlyhala: ' + e.message);
  }
});

// ---------- boot ----------
(function boot() {
  initTonweb();
  const stored = localStorage.getItem(LS_WALLET);
  if (stored) {
    showView('view-unlock');
  } else {
    showView('view-onboarding');
  }
})();

import init, { WalletCore, newSecrets, shrincsSignatureSize } from './pkg/wallet_core.js';
import * as store from './store.js';

const TREE_DEPTH = 64;          // unbalanced SHRINCS tree: 65 stateful signatures
const EXPLORER = 'https://mempool.shrincsnet.com';
const FAUCET = 'https://faucet.shrincsnet.com';
const SYNC_MS = 30_000;
const HASHCOVER_ACTIVATION_HEIGHT = 1850;

const $ = (id) => document.getElementById(id);
const show = (id) => { for (const v of document.querySelectorAll('.view')) v.hidden = v.id !== id; };
const sats = (n) => Number(n).toLocaleString('en-US');
const btc = (n) => (Number(n) / 1e8).toLocaleString('en-US', { minimumFractionDigits: 8, maximumFractionDigits: 8 });

let core = null;      // WalletCore, while unlocked
let vault = null;     // stored vault record
let info = null;      // keyInfo()
let syncTimer = null;
let pending = null;   // { built, leaf, to }
let tripped = false;
// Transactions this page broadcast that the explorer has not indexed yet (it lags a few seconds).
// They are fed to the wallet until the explorer lists them, so a quick second send never builds
// on a coin the first one already spent. Kept for the tab's lifetime, including reloads.
const PENDING_KEY = 'shrincsnet-wallet-pending';
const ownPending = new Map(Object.entries(JSON.parse(sessionStorage.getItem(PENDING_KEY) || '{}')));
const savePending = () => sessionStorage.setItem(PENDING_KEY, JSON.stringify(Object.fromEntries(ownPending)));

// ---- helpers ---------------------------------------------------------------------------------

function flash(el, msg, kind = 'error') {
  const box = typeof el === 'string' ? $(el) : el;
  box.textContent = msg;
  box.className = `msg ${kind}`;
  box.hidden = !msg;
}

async function api(path, opts) {
  const r = await fetch(`/api${path}`, opts);
  const body = await r.text();
  if (!r.ok) throw new Error(body || `${r.status} ${r.statusText}`);
  return body;
}
const apiJson = async (path) => JSON.parse(await api(path));

function busy(button, on, label) {
  if (on) { button.dataset.label = button.textContent; button.textContent = label; button.disabled = true; }
  else { button.textContent = button.dataset.label ?? button.textContent; button.disabled = false; }
}

function download(filename, text) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

function checkPassphrase(p1, p2) {
  if (p1.length < 10) return 'Use a passphrase of at least 10 characters.';
  if (p1 !== p2) return 'The passphrases do not match.';
  return '';
}

// ---- create / restore / unlock -----------------------------------------------------------------

function updateProposal() {
  const hashcover = $('create-form').proposal.value === 'hashcover';
  $('delving-options').hidden = hashcover;
  $('delving-options').disabled = hashcover;
}

async function createWallet(e) {
  e.preventDefault();
  const form = new FormData(e.target);
  const kind = form.get('proposal') === 'hashcover' ? 'hashcover' : form.get('kind');
  const p1 = $('create-pass').value, p2 = $('create-pass2').value;
  const problem = checkPassphrase(p1, p2);
  if (problem) return flash('create-msg', problem);
  const button = e.submitter; busy(button, true, 'Generating keys…');
  try {
    if (kind === 'hashcover' && !(Number(await api('/blocks/tip/height')) >= HASHCOVER_ACTIVATION_HEIGHT)) {
      throw new Error('HashCover is not active at the current SHRINCSnet block height.');
    }
    const secrets = newSecrets(kind, TREE_DEPTH,
      crypto.getRandomValues(new Uint8Array(48)), crypto.getRandomValues(new Uint8Array(64)));
    const w = new WalletCore(secrets);
    const k = w.keyInfo();
    // A fresh key: its stateful path starts at counter 0.
    const rec = await store.registerKey(k.shrincs_pubkey, 0, 'new');
    if (rec.next !== 0 || rec.reason !== 'new') throw new Error('This SHRINCS key already has state on this device.');
    vault = await sealVault(secrets, k, p1);
    await store.saveVault(vault);
    await store.requestPersistence();
    core = w; info = k;
    $('create-form').reset();
    updateProposal();
    openWallet();
    $('backup-nag').hidden = false;
  } catch (err) {
    flash('create-msg', err.message ?? String(err));
  } finally { busy(button, false); }
}

async function sealVault(secrets, k, passphrase) {
  return {
    format: store.BACKUP_FORMAT, version: 1, network: 'shrincsnet-signet',
    created: new Date().toISOString(), kind: secrets.kind, structure: secrets.structure,
    address: k.address, descriptor: k.descriptor, shrincs_pubkey: k.shrincs_pubkey,
    note: 'The SHRINCS signing state is deliberately not part of this file. A wallet restored from it signs statelessly.',
    ...(await store.encryptSecrets(secrets, passphrase)),
  };
}

async function restoreWallet(e) {
  e.preventDefault();
  const file = $('restore-file').files[0];
  const pass = $('restore-pass').value;
  if (!file) return flash('restore-msg', 'Choose a backup file.');
  const button = e.submitter; busy(button, true, 'Decrypting…');
  try {
    let backup;
    try { backup = JSON.parse(await file.text()); } catch { throw new Error('That is not a wallet backup file.'); }
    if (backup.format !== store.BACKUP_FORMAT) throw new Error('That is not a SHRINCSnet wallet backup.');
    const secrets = await store.decryptSecrets(backup, pass);
    const w = new WalletCore(secrets);
    const k = w.keyInfo();
    if (k.shrincs_pubkey !== backup.shrincs_pubkey || k.address !== backup.address) {
      throw new Error('The backup does not match its own keys.');
    }
    // A restored key may have signed after the backup was made: stateless only, unless this
    // device already tracks it (then its own record stays authoritative).
    await store.registerKey(k.shrincs_pubkey, null, 'restored');
    vault = { ...backup, kind: secrets.kind, structure: secrets.structure };
    await store.saveVault(vault);
    await store.requestPersistence();
    core = w; info = k;
    $('restore-form').reset();
    openWallet();
  } catch (err) {
    flash('restore-msg', err.message ?? String(err));
  } finally { busy(button, false); }
}

async function unlock(e) {
  e.preventDefault();
  const button = e.submitter; busy(button, true, 'Unlocking…');
  try {
    const secrets = await store.decryptSecrets(vault, $('unlock-pass').value);
    core = new WalletCore(secrets);
    info = core.keyInfo();
    vault = { ...vault, kind: secrets.kind, structure: secrets.structure };
    $('unlock-pass').value = '';
    openWallet();
  } catch (err) {
    flash('unlock-msg', err.message ?? String(err));
  } finally { busy(button, false); }
}

function lock() {
  clearInterval(syncTimer);
  core?.free(); core = null; info = null; pending = null;
  $('send-form').reset(); hideReview();
  flash('unlock-msg', '');
  $('unlock-address').textContent = vault?.address ?? '';
  show('view-unlock');
}

// ---- wallet view -------------------------------------------------------------------------------

function openWallet() {
  show('view-wallet');
  $('address').textContent = info.address;
  $('address-link').href = `${EXPLORER}/address/${info.address}`;
  $('faucet-link').href = `${FAUCET}/?address=${info.address}`;
  $('kind-label').textContent = info.hashcover ? 'HashCover · SHRINCS tapscript (0xc0)'
    : vault.kind.startsWith('hybrid') ? 'Delving Bitcoin · hybrid PQC leaf + ECC leaf'
    : 'Delving Bitcoin · SHRINCS leaf + ECC leaf';
  $('spending-leaves').hidden = info.hashcover;
  $('send-form').leaf.value = 'pqc';
  $('ecc-tripped').hidden = true;
  $('descriptor').textContent = info.descriptor;
  renderState();
  sync();
  clearInterval(syncTimer);
  syncTimer = setInterval(sync, SYNC_MS);
  loadFees();
}

async function renderState() {
  const rec = await store.getState(info.shrincs_pubkey);
  const cap = info.stateful_capacity;
  const el = $('state'), note = $('state-note');
  if (rec && rec.next !== null) {
    const left = cap - rec.next;
    el.textContent = `${left} of ${cap} stateful signatures left`;
    note.textContent = `Next PQC signature: about ${sats(shrincsSignatureSize(vault.structure, BigInt(rec.next)))} bytes. After the last one, the wallet signs statelessly (${sats(shrincsSignatureSize(vault.structure, undefined))} bytes).`;
  } else {
    el.textContent = 'Stateless signing only';
    note.textContent = rec?.reason === 'exhausted'
      ? 'All stateful signatures have been used. PQC spends now carry 5,777-byte stateless SHRINCS signatures, which cost more in fees.'
      : 'This wallet was restored from a backup, so it cannot know which stateful signatures were already used. PQC spends carry 5,777-byte stateless SHRINCS signatures.';
  }
  return rec;
}

async function txHex(txid) {
  let hex = await store.cachedTxHex(txid);
  if (!hex) { hex = await api(`/tx/${txid}/hex`); await store.cacheTxHex(txid, hex); }
  return hex;
}

async function addressTxs(address) {
  const all = await apiJson(`/address/${address}/txs`);
  let confirmed = all.filter((t) => t.status.confirmed);
  while (confirmed.length >= 25) {  // the API pages confirmed history 25 at a time
    const page = await apiJson(`/address/${address}/txs/chain/${confirmed[confirmed.length - 1].txid}`);
    if (!page.length) break;
    all.push(...page); confirmed = page;
  }
  return all;
}

let syncing = false;
async function sync() {
  if (!core || syncing) return;
  syncing = true;
  $('sync-status').textContent = 'syncing…';
  try {
    const [height, hash, txs, tw] = await Promise.all([
      api('/blocks/tip/height'), api('/blocks/tip/hash'), addressTxs(info.address),
      apiJson('/v1/p2mr/tripwire').catch(() => null),
    ]);
    const now = Math.floor(Date.now() / 1000);
    const data = {
      tip: { height: Number(height), hash },
      txs: await Promise.all(txs.map(async (t) => ({
        hex: await txHex(t.txid),
        block: t.status.confirmed ? { height: t.status.block_height, hash: t.status.block_hash } : null,
        block_time: t.status.confirmed ? t.status.block_time : null,
        seen: now,
        prevouts: t.vin.filter((v) => v.prevout).map((v) => ({
          txid: v.txid, vout: v.vout, value: v.prevout.value, script_hex: v.prevout.scriptpubkey })),
      }))),
    };
    const listed = new Set(txs.map((t) => t.txid));
    for (const [txid, p] of ownPending) {
      if (listed.has(txid) || now - p.at > 3600) ownPending.delete(txid);
      // Prefer explorer mempool entries over unindexed local transactions and their descendants.
      else data.txs.push({ hex: p.hex, block: null, block_time: null, seen: now - 1, local_pending: true, prevouts: [] });
    }
    savePending();
    if (!core) return;
    core.apply(data);
    tripped = !!tw?.tripped;
    renderBalances();
    $('sync-status').textContent = `synced at height ${sats(height)}`;
  } catch (err) {
    $('sync-status').textContent = `sync failed: ${err.message}`;
  } finally { syncing = false; }
}

function renderBalances() {
  const b = core.balance();
  $('balance').textContent = btc(b.total);
  $('balance-detail').textContent = b.pending
    ? `${sats(b.confirmed)} sats confirmed · ${sats(b.pending)} sats pending` : `${sats(b.confirmed)} sats`;
  $('ecc-option').disabled = info.hashcover || tripped;
  $('ecc-tripped').hidden = info.hashcover || !tripped;
  if ($('ecc-option').disabled && $('send-form').leaf.value === 'ecc') $('send-form').leaf.value = 'pqc';

  const list = core.transactions();
  const tbody = $('history');
  tbody.replaceChildren();
  $('history-empty').hidden = list.length > 0;
  for (const t of list) {
    const net = t.received - t.sent;
    const tr = document.createElement('tr');
    const when = t.height ? `block ${sats(t.height)}` : 'pending';
    const date = t.time ? new Date(t.time * 1000).toLocaleString() : '';
    tr.innerHTML = `
      <td class="m"><a href="${EXPLORER}/tx/${t.txid}" target="_blank" rel="noopener">${t.txid.slice(0, 10)}…${t.txid.slice(-6)}</a>
        <small>${date}</small></td>
      <td>${when}<small>${sats(t.vsize)} vB${t.fee != null && t.sent ? ` · fee ${sats(t.fee)}` : ''}</small></td>
      <td class="m amt ${net >= 0 ? 'in' : 'out'}">${net >= 0 ? '+' : '−'}${sats(Math.abs(net))}</td>`;
    tbody.append(tr);
  }
}

async function loadFees() {
  try {
    const f = await apiJson('/v1/fees/recommended');
    const rate = Math.max(1, f.halfHourFee ?? 1);
    if (!$('fee').value) $('fee').value = rate;
    $('fee-hint').textContent = `suggested: ${f.fastestFee} fast · ${f.halfHourFee} normal · ${f.hourFee} slow sat/vB`;
  } catch { if (!$('fee').value) $('fee').value = 1; }
}

// ---- send ----------------------------------------------------------------------------------------

async function review(e) {
  e.preventDefault();
  flash('send-msg', '');
  const f = e.target;
  const to = f.to.value.trim();
  const leaf = info.hashcover ? 'pqc' : f.leaf.value;
  const drain = f.drain.checked;
  const amount = drain ? 0 : Math.round(Number(f.amount.value));
  const fee = Number(f.fee.value);
  if (!WalletCore.isValidAddress(to)) return flash('send-msg', 'That is not a valid signet address.');
  if (!drain && !(amount >= 330)) return flash('send-msg', 'Enter an amount of at least 330 sats.');
  if (!(fee >= 1 && fee <= 10000)) return flash('send-msg', 'Enter a fee rate between 1 and 10000 sat/vB.');
  if (leaf === 'ecc' && tripped) return flash('send-msg', 'The Tripwire is tripped: the P-521 leaf can no longer be spent.');
  try {
    await sync();
    const rec = await store.getState(info.shrincs_pubkey);
    const next = leaf === 'pqc' && rec && rec.next !== null && rec.next < info.stateful_capacity
      ? BigInt(rec.next) : undefined;
    const built = core.build(to, BigInt(amount), drain, fee, leaf, next);
    pending = { built, leaf, nextCounter: next === undefined ? null : Number(next) };
    const plus = vault.kind.startsWith('hybrid') ? ' plus the classical signature(s)' : '';
    const leafLabel = info.hashcover ? 'HashCover · SHRINCS tapscript (0xc0)'
      : leaf === 'ecc' ? 'P-521 (ECC, leaf version 0xc4)'
      : vault.kind.startsWith('hybrid') ? 'Hybrid (PQC, leaf version 0xc2)' : 'SHRINCS (PQC, leaf version 0xc2)';
    const sig = leaf === 'ecc' ? 'P-521 Schnorr, 132 bytes per input'
      : next === undefined ? `SHRINCS stateless, ${sats(shrincsSignatureSize(vault.structure, undefined))} bytes per input${plus}`
      : `SHRINCS stateful, from ${sats(shrincsSignatureSize(vault.structure, next))} bytes per input${plus} (uses ${built.inputs} of the remaining stateful signatures)`;
    $('review-body').innerHTML = `
      <tr><td>To</td><td class="m">${to}</td></tr>
      <tr><td>Amount</td><td class="m">${sats(drain ? built.amount : amount)} sats${drain ? ' <small>everything, less the fee</small>' : ''}</td></tr>
      <tr><td>Fee</td><td class="m">${sats(built.fee)} sats <small>at ${built.fee_rate} sat/vB, about ${sats(built.est_vsize)} vB</small></td></tr>
      <tr><td>Inputs</td><td class="m">${built.inputs}</td></tr>
      <tr><td>Spending leaf</td><td>${leafLabel}<small>${sig}</small></td></tr>`;
    $('review').hidden = false;
    $('send-form').hidden = true;
  } catch (err) {
    flash('send-msg', err.message ?? String(err));
  }
}

function hideReview() {
  $('review').hidden = true; $('send-form').hidden = false; pending = null;
}

async function confirmSend() {
  if (!pending) return;
  const review = pending;
  const wallet = core;
  const keys = info;
  const button = $('confirm-send');
  busy(button, true, 'Signing…');
  flash('review-msg', '');
  try {
    let reserved = [];
    if (review.leaf === 'pqc') {
      // Record the counters as used, on disk, BEFORE signing with them.
      reserved = await store.reserveCounters(keys.shrincs_pubkey, review.built.inputs, keys.stateful_capacity,
        keys.hashcover ? review.nextCounter : undefined);
    }
    if (wallet !== core || review !== pending) return;
    if (reserved === null) {
      hideReview();
      flash('send-msg', 'Signing state changed after review. Review the transaction again to update the fee.');
      await renderState();
      return;
    }
    const aux = crypto.getRandomValues(new Uint8Array(32));
    const signed = wallet.sign(review.built.psbt, review.leaf, BigUint64Array.from(reserved.map(BigInt)), aux);
    if (keys.hashcover && signed.vsize > review.built.est_vsize) {
      hideReview();
      flash('send-msg', 'The signed transaction exceeded its estimated size. Review the transaction again.');
      await renderState();
      return;
    }
    await renderState();
    busy(button, true, 'Broadcasting…');
    const txid = (await api('/tx', { method: 'POST', body: signed.tx_hex })).trim();
    ownPending.set(txid, { hex: signed.tx_hex, at: Math.floor(Date.now() / 1000) }); savePending();
    const sigs = signed.signatures.map((s) => `input ${s.input}: ${s.shrincs ? `SHRINCS ${s.shrincs.toLowerCase()}` : 'P-521'}, ${sats(s.size)} B`).join('; ');
    hideReview();
    $('send-form').reset(); loadFees();
    flash('send-msg', '', 'ok');
    const m = $('send-msg');
    m.hidden = false; m.className = 'msg ok';
    m.innerHTML = `Sent. <a href="${EXPLORER}/tx/${txid}" target="_blank" rel="noopener" class="m">${txid}</a><br><small>${sats(signed.vsize)} vB, fee ${sats(signed.fee)} sats (${signed.fee_rate.toFixed(2)} sat/vB). ${sigs}.</small>`;
    setTimeout(sync, 1500);
  } catch (err) {
    flash('review-msg', err.message ?? String(err));
    await renderState();
  } finally { busy(button, false); }
}

// ---- backup / delete -----------------------------------------------------------------------------

function downloadBackup() {
  download(`shrincsnet-wallet-${vault.address.slice(0, 12)}.json`, JSON.stringify(vault, null, 2));
  $('backup-nag').hidden = true;
}

async function deleteWallet() {
  const typed = prompt('This removes the wallet from this browser. Without a backup the coins are lost.\n\nType DELETE to confirm.');
  if (typed !== 'DELETE') return;
  await store.deleteVault();   // the SHRINCS state record is kept on purpose
  vault = null; lock(); show('view-start');
}

// ---- start -----------------------------------------------------------------------------------------

async function main() {
  await init();
  $('proposal-options').addEventListener('change', updateProposal);
  updateProposal();
  $('create-form').addEventListener('submit', createWallet);
  $('restore-form').addEventListener('submit', restoreWallet);
  $('unlock-form').addEventListener('submit', unlock);
  $('send-form').addEventListener('submit', review);
  $('cancel-send').addEventListener('click', hideReview);
  $('confirm-send').addEventListener('click', confirmSend);
  $('lock').addEventListener('click', lock);
  $('backup').addEventListener('click', downloadBackup);
  $('backup-nag-btn').addEventListener('click', downloadBackup);
  $('delete').addEventListener('click', deleteWallet);
  $('refresh').addEventListener('click', sync);
  $('copy').addEventListener('click', async () => {
    await navigator.clipboard.writeText(info.address);
    $('copy').textContent = 'Copied'; setTimeout(() => { $('copy').textContent = 'Copy'; }, 1200);
  });
  $('send-form').drain.addEventListener('change', (e) => { $('amount').disabled = e.target.checked; });
  for (const b of document.querySelectorAll('[data-show]')) b.addEventListener('click', () => show(b.dataset.show));

  vault = await store.loadVault();
  show(vault ? 'view-unlock' : 'view-start');
  if (vault) $('unlock-address').textContent = vault.address;
}

main().catch((err) => {
  document.body.insertAdjacentHTML('afterbegin', `<p class="msg error wrap">The wallet failed to load: ${err.message}</p>`);
});

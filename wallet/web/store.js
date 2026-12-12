// Browser storage for the SHRINCSnet wallet.
//
// Two IndexedDB stores:
//   vault         the wallet: public metadata plus the secrets, encrypted with the passphrase
//   shrincs_state one record per SHRINCS public key: the next unused stateful counter, or null when
//                 the key may only sign statelessly. These records are NEVER deleted, not even
//                 when the wallet is removed, so that re-importing a key on this device can never
//                 bring an already-used counter back.

const DB_NAME = 'shrincsnet-wallet';
const DB_VERSION = 1;
const PBKDF2_ITERATIONS = 600_000;
export const BACKUP_FORMAT = 'shrincsnet-wallet-backup';

let dbPromise;
function db() {
  dbPromise ??= new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const d = req.result;
      if (!d.objectStoreNames.contains('vault')) d.createObjectStore('vault');
      if (!d.objectStoreNames.contains('shrincs_state')) d.createObjectStore('shrincs_state', { keyPath: 'pubkey' });
      if (!d.objectStoreNames.contains('txcache')) d.createObjectStore('txcache');
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
  return dbPromise;
}

// Runs fn(store) in a transaction and resolves only once the transaction has committed.
// 'strict' durability asks the browser to flush to disk before reporting completion.
async function tx(storeName, mode, fn) {
  const d = await db();
  return new Promise((resolve, reject) => {
    const t = d.transaction(storeName, mode, { durability: mode === 'readwrite' ? 'strict' : 'default' });
    let result;
    Promise.resolve(fn(t.objectStore(storeName)))
      .then((r) => { result = r; })
      .catch((e) => { try { t.abort(); } catch {} reject(e); });
    t.oncomplete = () => resolve(result);
    t.onerror = () => reject(t.error);
    t.onabort = () => reject(t.error ?? new Error('transaction aborted'));
  });
}

const req = (r) => new Promise((resolve, reject) => { r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error); });

// ---- vault ---------------------------------------------------------------------------------

export const loadVault = () => tx('vault', 'readonly', (s) => req(s.get('wallet')));
export const saveVault = (v) => tx('vault', 'readwrite', (s) => req(s.put(v, 'wallet')));
export const deleteVault = () => tx('vault', 'readwrite', (s) => req(s.delete('wallet')));

// ---- tx cache (raw transactions are immutable) ---------------------------------------------

export const cachedTxHex = (txid) => tx('txcache', 'readonly', (s) => req(s.get(txid)));
export const cacheTxHex = (txid, hex) => tx('txcache', 'readwrite', (s) => req(s.put(hex, txid)));

// ---- SHRINCS state -------------------------------------------------------------------------

export const getState = (pubkey) => tx('shrincs_state', 'readonly', (s) => req(s.get(pubkey)));

// Registers a key. `next` is 0 for a freshly generated key, null for one that may have signed
// before (a restore). An existing record always wins: state is never reset.
export async function registerKey(pubkey, next, reason) {
  return tx('shrincs_state', 'readwrite', async (s) => {
    const existing = await req(s.get(pubkey));
    if (existing) return existing;
    const rec = { pubkey, next, reason, updated: Date.now() };
    await req(s.put(rec));
    return rec;
  });
}

// Reserves up to `count` stateful counters below `capacity`, durably, under a cross-tab lock.
// Resolves with the reserved counters (possibly empty: sign statelessly) only after the new state
// has been committed to disk. With an expected next counter, null means the review is stale
// and nothing was reserved. Omit expectedNext to reserve against the current state.
export async function reserveCounters(pubkey, count, capacity, expectedNext) {
  const work = () => tx('shrincs_state', 'readwrite', async (s) => {
    const rec = await req(s.get(pubkey));
    const current = rec && rec.next !== null && rec.next < capacity ? rec.next : null;
    if (expectedNext !== undefined && current !== expectedNext) return null;
    if (current === null) return [];
    const counters = [];
    for (let c = rec.next; c < capacity && counters.length < count; c++) counters.push(c);
    const next = rec.next + counters.length;
    await req(s.put({ ...rec, next: next >= capacity ? null : next,
                      reason: next >= capacity ? 'exhausted' : rec.reason, updated: Date.now() }));
    return counters;
  });
  if (navigator.locks) return navigator.locks.request('shrincsnet-shrincs-state', work);
  return work();
}

// ---- passphrase encryption -----------------------------------------------------------------

const enc = new TextEncoder();
const dec = new TextDecoder();
export const b64 = (u8) => btoa(String.fromCharCode(...u8));
export const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function deriveKey(passphrase, salt, iterations) {
  const base = await crypto.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, base,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

export async function encryptSecrets(secrets, passphrase) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(passphrase, salt, PBKDF2_ITERATIONS);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(secrets))));
  return { kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations: PBKDF2_ITERATIONS, salt: b64(salt) },
           cipher: { name: 'AES-GCM', iv: b64(iv) }, ciphertext: b64(ct) };
}

export async function decryptSecrets(box, passphrase) {
  const key = await deriveKey(passphrase, unb64(box.kdf.salt), box.kdf.iterations);
  try {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(box.cipher.iv) }, key, unb64(box.ciphertext));
    return JSON.parse(dec.decode(pt));
  } catch {
    throw new Error('Wrong passphrase, or the file is damaged.');
  }
}

export async function requestPersistence() {
  try { return await navigator.storage?.persist?.(); } catch { return false; }
}

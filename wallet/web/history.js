// The Electrum-backed explorer returns ten transactions per page, including pending ones.
const PAGE_SIZE = 10;
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// Reserve each request's slot before waiting. Idle time restores at most one burst.
export function pace(get, perSecond, burst) {
  const interval = 1000 / perSecond;
  let next = -Infinity;
  return async (path) => {
    const now = performance.now();
    next = Math.max(next + interval, now - burst * interval);
    if (next > now) await wait(next - now);
    return get(path);
  };
}

// A large history can exceed nginx's burst limits. Retry just that read, once.
async function read(get, arg) {
  try {
    return await get(arg);
  } catch (err) {
    if (err.status !== 429) throw err;
    await wait(1000);
    return get(arg);
  }
}

export async function addressTxs(address, apiJson, txHex) {
  const all = [], seen = new Set();
  let query = '';
  while (true) {
    const page = await read(apiJson, `/address/${address}/txs${query}`);
    if (page.length === 0) return all;

    // WalletCore.apply replaces the entire history. Never pass it a stalled, partial sync.
    const last = page[page.length - 1].txid;
    if (seen.has(last)) throw new Error('Transaction history did not advance.');

    const fresh = [];
    for (const tx of page) {
      if (seen.has(tx.txid)) continue;
      seen.add(tx.txid);
      fresh.push(tx);
    }
    // Fetch at most one page of uncached transactions at a time.
    const loaded = await Promise.all(fresh.map(async (tx) => ({
      ...tx, hex: await read(txHex, tx.txid),
    })));
    all.push(...loaded);
    if (page.length < PAGE_SIZE) return all;
    query = `?after_txid=${last}`;
  }
}

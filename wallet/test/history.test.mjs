// Node 22.7+ from the repository root: node --test wallet/test/history.test.mjs
import assert from 'node:assert/strict';
import test from 'node:test';
import { addressTxs, pace } from '../web/history.js';

const path = '/address/example/txs';
const tx = (_, i) => ({ txid: String(i), status: { confirmed: i >= 3 } });
const hex = async (id) => `raw-${id}`;

test('parallel reads share the burst and idle time replenishes it', async (t) => {
  let now = 0;
  const delays = [];
  t.mock.method(performance, 'now', () => now);
  t.mock.method(globalThis, 'setTimeout', (resolve, ms) => { delays.push(ms); resolve(); });
  const get = pace(hex, 2, 1); // one request plus one extra in a burst
  await Promise.all([0, 1, 2, 3].map(get));
  assert.deepEqual(delays, [500, 1000]);
  now = 10_000;
  await Promise.all([4, 5, 6].map(get));
  assert.deepEqual(delays, [500, 1000, 500]);
});

for (const count of [0, 9, 10, 11, 20, 52]) {
  test(`loads all ${count} transactions, including pending ones`, async () => {
    const history = Array.from({ length: count }, tx);
    const pages = [];
    const read = async (url) => {
      const start = pages.length * 10;
      assert.equal(url, start ? `${path}?after_txid=${start - 1}` : path);
      pages.push(start);
      return history.slice(start, start + 10);
    };
    const result = await addressTxs('example', read, hex);
    assert.equal(pages.length, Math.floor(count / 10) + 1);
    assert.deepEqual(result, history.map((t) => ({ ...t, hex: `raw-${t.txid}` })));
  });
}

test('overlapping pages load each transaction once', async () => {
  const history = Array.from({ length: 12 }, tx);
  const pages = [history.slice(0, 10), history.slice(8)];
  const loaded = [];
  const result = await addressTxs('example', async () => pages.shift(), (id) => {
    loaded.push(id);
    return hex(id);
  });
  assert.deepEqual(loaded, history.map((t) => t.txid));
  assert.deepEqual(result.map((t) => t.txid), loaded);
});

test('a stalled or failed second page never returns a partial history', async () => {
  const page = Array.from({ length: 10 }, tx);
  let calls = 0;
  await assert.rejects(addressTxs('example', async () => {
    assert(++calls <= 2);
    return page;
  }, hex), /did not advance/);
  await assert.rejects(addressTxs('example', async (url) => {
    if (url !== path) throw new Error('offline');
    return page;
  }, hex), /offline/);
});

test('a rate limit retries only the affected page, once', async () => {
  const history = Array.from({ length: 11 }, tx);
  const reads = [];
  const result = await addressTxs('example', async (url) => {
    reads.push(url);
    if (url === path) return history.slice(0, 10);
    if (reads.length === 2) throw Object.assign(new Error('busy'), { status: 429 });
    return history.slice(10);
  }, hex);
  assert.deepEqual(reads, [path, path + '?after_txid=9', path + '?after_txid=9']);
  assert.equal(result.length, 11);
});

test('a persistent rate limit on a transaction stops after one retry', async () => {
  const reads = [];
  const load = async (id) => {
    reads.push(id);
    if (id === '1') throw Object.assign(new Error('still busy'), { status: 429 });
    return hex(id);
  };
  const page = Array.from({ length: 2 }, tx);
  await assert.rejects(addressTxs('example', async () => page, load), /still busy/);
  assert.deepEqual(reads, ['0', '1', '1']);
});

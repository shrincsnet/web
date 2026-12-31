// End-to-end test of the wallet core (../web/pkg) against a real node on regtest.
//
//   node tests/regtest.mjs /path/to/bitcoind      (a build of shrincsnet/bitcoin-dev waystone-hashstone)
//
// Every kind of wallet is funded by mining to its output, and spends through both leaves, with
// stateful and stateless SHRINCS signatures, one and several inputs, and change.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { webcrypto } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as wasm from '../../web/pkg/wallet_core.js';

const bitcoind = process.argv[2];
if (!bitcoind) { console.error('usage: regtest.mjs /path/to/bitcoind'); process.exit(2); }
wasm.initSync({ module: readFileSync(new URL('../../web/pkg/wallet_core_bg.wasm', import.meta.url)) });

const PORT = 20000 + Math.floor(Math.random() * 20000);
const dir = mkdtempSync(join(tmpdir(), 'wallet-core-'));
const node = spawn(bitcoind, ['-regtest', `-datadir=${dir}`, `-rpcport=${PORT}`, '-listen=0', '-txindex', '-dnsseed=0', '-fixedseeds=0',
  '-rpcuser=test', '-rpcpassword=test', '-testactivationheight=hashstone@1', '-testactivationheight=waystone@1'], { stdio: ['ignore', 'ignore', 'inherit'] });

async function rpc(method, ...params) {
  const r = await fetch(`http://127.0.0.1:${PORT}/`, { method: 'POST', body: JSON.stringify({ id: 1, method, params }),
    headers: { authorization: `Basic ${Buffer.from('test:test').toString('base64')}` } });
  const j = await r.json();
  if (j.error) throw new Error(`${method}: ${j.error.message}`);
  return j.result;
}
const random = (n) => webcrypto.getRandomValues(new Uint8Array(n));
const DEPTH = 32;
const mine = (n, script) => rpc('getdescriptorinfo', `raw(${script})`).then((d) => rpc('generatetodescriptor', n, d.descriptor));

function make(kind) {
  const secrets = wasm.newSecrets(kind, DEPTH, random(48), random(66), kind.endsWith('secp256k1') ? random(32) : undefined);
  return { kind, secrets, core: new wasm.WalletCore(secrets), history: new Set() };
}

// What a page or the MCP server does with the explorer, with the node instead.
async function sync(w) {
  const tip = await rpc('getblockcount');
  const txs = [];
  for (const txid of w.history) {
    const t = await rpc('getrawtransaction', txid, 1);
    const height = t.blockhash ? (await rpc('getblockheader', t.blockhash)).height : null;
    const prevouts = [];
    for (const v of t.vin) {
      if (!v.txid) continue;
      const o = (await rpc('getrawtransaction', v.txid, 1)).vout[v.vout];
      prevouts.push({ txid: v.txid, vout: v.vout, value: Math.round(o.value * 1e8), script_hex: o.scriptPubKey.hex });
    }
    txs.push({ hex: t.hex, block: height == null ? null : { height, hash: t.blockhash }, block_time: t.blocktime ?? null, seen: 1, prevouts });
  }
  w.core.apply({ tip: { height: tip }, txs });
}

async function send(w, to, sats, drain, rate, leaf, counters) {
  const built = w.core.build(to, BigInt(sats), drain, rate, leaf, counters?.length ? counters[0] : undefined);
  const signed = w.core.sign(built.psbt, leaf, BigUint64Array.from((counters ?? []).slice(0, built.inputs)), random(32));
  assert.equal(signed.vsize, built.est_vsize);
  assert.equal(signed.fee, built.fee);
  assert.ok(signed.fee >= signed.vsize * rate - 1e-6 && signed.fee < signed.vsize * rate + 2 + 330 + 50 * rate, `fee ${signed.fee} for ${signed.vsize} vB at ${rate}`);
  const [check] = await rpc('testmempoolaccept', [signed.tx_hex]);
  assert.equal(check.allowed, true, JSON.stringify(check));
  assert.equal(check.txid, signed.txid);
  assert.equal(check.vsize, signed.vsize);
  // The node checks the signature: one that is off by a bit is refused.
  const pos = signed.tx_hex.length - 8 - 2 * 700;
  const bad = signed.tx_hex.slice(0, pos) + (parseInt(signed.tx_hex[pos], 16) ^ 1).toString(16) + signed.tx_hex.slice(pos + 1);
  if (leaf === 'pqc') assert.equal((await rpc('testmempoolaccept', [bad]))[0].allowed, false);
  await rpc('sendrawtransaction', signed.tx_hex);
  w.history.add(signed.txid);
  return signed;
}

try {
  for (let i = 0; ; i++) {
    try { await rpc('getblockcount'); break; } catch (e) { if (i > 100) throw e; await new Promise((r) => setTimeout(r, 200)); }
  }
  const dest = make('pqc');
  const wallets = ['pqc', 'hybrid', 'pqc_secp256k1', 'hybrid_secp256k1'].map(make);
  for (const w of wallets) {
    assert.match(w.core.address(), /^tb1r/);
    assert.equal(w.core.scriptPubkeyHex(), (await rpc('decodescript', w.core.scriptPubkeyHex())).asm.replace(/^3 /, '5320'));
    for (const hash of await mine(3, w.core.scriptPubkeyHex())) w.history.add((await rpc('getblock', hash)).tx[0]);
    await sync(w);
    assert.throws(() => w.core.build(dest.core.address(), 1000n, false, 1, 'ecc', undefined), /no coins/);
  }
  await mine(100, '51');
  const REWARD = 50e8;
  for (const w of wallets) {
    const types = { pqc: [0x40, 0x02], hybrid: [0x42, 0x02], pqc_secp256k1: [0x40, 0x03], hybrid_secp256k1: [0x43, 0x03] }[w.kind];
    assert.deepEqual(w.core.keyInfo().leaves.map((l) => l.key_type), types);
    await sync(w);
    assert.deepEqual(w.core.balance(), { confirmed: 3 * REWARD, pending: 0, total: 3 * REWARD });

    // ECC leaf, with change; then an unconfirmed chain on top, stateful from counter 0.
    const a = await send(w, dest.core.address(), 1_000_000, false, 2.5, 'ecc');
    assert.equal(a.signatures[0].size, types[1] === 0x02 ? 132 : 196);
    assert.equal(a.signatures[0].shrincs, null);
    await sync(w);
    assert.equal(w.core.balance().total, 3 * REWARD - 1_000_000 - a.fee);
    // Two inputs: more than any one coin.
    const b = await send(w, dest.core.address(), 60e8, false, 1, 'pqc', [0n, 1n, 2n]);
    const extra = { 0x40: 1, 0x42: 132, 0x43: 196 }[types[0]];
    assert.deepEqual(b.signatures.map((s) => [s.shrincs, s.size]), [['stateful', 548 + extra], ['stateful', 564 + extra]]);
    assert.deepEqual(b.counters_used, [0, 1]);
    await mine(1, '51'); await sync(w);
    // The last counter, then one beyond it, which signs statelessly.
    const c = await send(w, dest.core.address(), 2_000, false, 3, 'pqc', [BigInt(DEPTH)]);
    assert.equal(c.signatures[0].size, wasm.shrincsSignatureSize(w.secrets.structure, BigInt(DEPTH)) + extra);
    await mine(1, '51'); await sync(w);
    const d = await send(w, dest.core.address(), 0, true, 1.1, 'pqc', [BigInt(DEPTH + 1)]);
    assert.ok(d.signatures.every((s) => s.shrincs === 'stateless' && s.size === 5777 + extra));
    assert.deepEqual(d.counters_used, []);
    await mine(1, '51'); await sync(w);
    assert.equal(w.core.balance().total, 0);
    const list = w.core.transactions();
    assert.equal(list.find((t) => t.txid === d.txid).fee, d.fee);
    console.log(`${w.kind}: ok (vsizes ${[a, b, c, d].map((t) => t.vsize).join(', ')})`);
  }

  // Refusals.
  const w = wallets[0];
  const { design, ...old } = w.secrets;  // as in backups of the earlier wallet
  assert.equal(design, 'waystone');
  assert.throws(() => new wasm.WalletCore(old), /first chain/);
  assert.throws(() => new wasm.WalletCore({ ...w.secrets, kind: 'nope' }), /unknown wallet kind/);
  assert.throws(() => wasm.newSecrets('pqc', 0, random(48), random(66), undefined), /depth/);
  assert.ok(wasm.WalletCore.isValidAddress(w.core.address()) && !wasm.WalletCore.isValidAddress(w.core.address().replace(/.$/, (c) => (c === 'q' ? 'p' : 'q'))));
  for (const hash of await mine(1, w.core.scriptPubkeyHex())) w.history.add((await rpc('getblock', hash)).tx[0]);
  await mine(100, '51'); await sync(w);
  assert.throws(() => w.core.build(dest.core.address(), 329n, false, 1, 'ecc', undefined), /at least 330/);
  assert.throws(() => w.core.build(dest.core.address(), BigInt(1000e8), false, 1, 'ecc', undefined), /not enough coins/);
  const built = w.core.build(dest.core.address(), 1000n, false, 1, 'pqc', 5n);
  assert.throws(() => w.core.sign(built.psbt, 'pqc', BigUint64Array.from([5n, 5n]), random(32)), /reserved twice/);
  assert.throws(() => dest.core.sign(built.psbt, 'pqc', new BigUint64Array(), random(32)), /does not spend an output of this wallet/);

  // A replaced transaction, still listed by the page, does not count.
  const first = w.core.sign(built.psbt, 'pqc', BigUint64Array.from([5n]), random(32));
  const second = await send(w, dest.core.address(), 5000, false, 9, 'ecc');
  await mine(1, '51'); await sync(w);
  const total = w.core.balance().total;
  const t = await rpc('getrawtransaction', second.txid, 1);
  const history = [];
  for (const id of w.history) {
    const x = await rpc('getrawtransaction', id, 1);
    history.push({ hex: x.hex, block: { height: (await rpc('getblockheader', x.blockhash)).height }, block_time: x.blocktime, seen: 1, prevouts: [] });
  }
  w.core.apply({ tip: { height: await rpc('getblockcount') }, txs: [{ hex: first.tx_hex, block: null, block_time: null, seen: 9, prevouts: [] }, ...history] });
  assert.equal(w.core.balance().total, total);
  assert.ok(t.confirmations >= 1);
  console.log('refusals and conflicts: ok');
} finally {
  node.kill();
  await new Promise((r) => node.once('exit', r));
  rmSync(dir, { recursive: true, force: true });
}

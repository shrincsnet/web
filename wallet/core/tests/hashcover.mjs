// Run with Node after generating wallet/web/pkg with wasm-bindgen.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { initSync, newSecrets, WalletCore } from '../../web/pkg/wallet_core.js';

initSync({ module: readFileSync(new URL('../../web/pkg/wallet_core_bg.wasm', import.meta.url)) });
const seed = new Uint8Array(48).fill(42);
const classical = new Uint8Array(64).fill(43);
const wallet = new WalletCore(newSecrets('hashcover', 4, seed, classical));
const to = new WalletCore(newSecrets('pqc', 4, seed, classical)).address();
const ourScript = Buffer.from(wallet.scriptPubkeyHex(), 'hex');
const tip = { height: 2000, hash: '02'.repeat(32) };
const block = { height: 1999, hash: '01'.repeat(32) };
const hash = (data) => createHash('sha256').update(data).digest();

function number(value, size = 4) {
  const bytes = Buffer.alloc(size);
  if (size === 8) bytes.writeBigUInt64LE(BigInt(value));
  else bytes.writeUIntLE(value, 0, size);
  return bytes;
}

function tx(parent, amounts, { confirmed = null, seen = 2, tag = 1, script = ourScript } = {}) {
  const raw = Buffer.concat([
    number(2), number(1, 1), parent, number(parent.equals(Buffer.alloc(32)) ? 0xffffffff : 0),
    number(2, 1), Buffer.of(1, tag), number(0xffffffff), number(amounts.length, 1),
    ...amounts.flatMap((amount) => [number(amount, 8), number(script.length, 1), script]),
    number(0),
  ]);
  return { id: hash(hash(raw)), data: { hex: raw.toString('hex'), block: confirmed, block_time: confirmed ? 1 : null, seen } };
}

const funding = tx(Buffer.alloc(32, 7), [100_000, 1], { confirmed: block });
const drain = (rate) => wallet.build(to, 0n, true, rate, 'pqc', undefined);
const pay = (amount, rate) => wallet.build(to, BigInt(amount), false, rate, 'pqc', undefined);

// Exact fit with one input; the second output costs more to spend than it contributes.
const single = tx(Buffer.alloc(32, 8), [100_000], { confirmed: block });
wallet.apply({ tip, txs: [single.data] });
const oneInputFee = drain(10).fee;
wallet.apply({ tip, txs: [funding.data] });
assert.equal(pay(100_000 - oneInputFee, 10).inputs, 1);
const noChange = pay(100_000 - oneInputFee - 350, 10);
assert.equal(noChange.inputs, 1);
assert.equal(noChange.fee, oneInputFee + 350);
assert.equal(noChange.est_vsize, oneInputFee / 10);

// An explorer replacement wins over the cached original and its cached descendant.
const original = tx(funding.id, [50_000], { seen: 1 });
const child = tx(original.id, [40_000], { seen: 1 });
const replacement = tx(funding.id, [30_000]);
wallet.apply({ tip, txs: [child.data, replacement.data, original.data, funding.data] });
assert.equal(wallet.balance().pending, 30_000);
assert.equal(wallet.transactions().length, 2);
child.data.local_pending = true;
wallet.apply({ tip, txs: [child.data, replacement.data, funding.data] });
assert.equal(wallet.balance().pending, 30_000);
assert.equal(wallet.transactions().length, 2);

// The next block is the first eligible spend height for a coinbase 99 blocks behind the tip.
const immature = tx(Buffer.alloc(32), [10_000], { confirmed: block });
wallet.apply({ tip, txs: [immature.data] });
assert.equal(wallet.balance().confirmed, 0);
assert.throws(() => drain(1), /no spendable coins/);
wallet.apply({ tip: { ...tip, height: block.height + 99 }, txs: [immature.data] });
assert.equal(wallet.balance().confirmed, 10_000);

const many = tx(Buffer.alloc(32, 9), Array(70).fill(10_000), { confirmed: block });
wallet.apply({ tip, txs: [many.data] });
assert.throws(() => drain(1), /standard weight limit/);
const largeWallet = new WalletCore(newSecrets('hashcover', 12, seed, classical));
const script = Buffer.from(largeWallet.scriptPubkeyHex(), 'hex');
const nearLimit = tx(Buffer.alloc(32, 10), Array(70).fill(10_000), { confirmed: block, script });
largeWallet.apply({ tip, txs: [nearLimit.data] });
const p2wpkh = 'tb1qqh9unplravwtncfu48mh0kf6sg9kmcp69as97d';
const nearLimitFee = largeWallet.build(p2wpkh, 0n, true, 1, 'pqc', 9n).fee;
assert.throws(() => largeWallet.build(p2wpkh, BigInt(700_000 - nearLimitFee - 1000), false, 1, 'pqc', 9n),
  /change would exceed the standard transaction weight limit/);
console.log('HashCover conflict, coinbase maturity, coin selection, fees, and weight checks passed');

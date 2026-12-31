// SHRINCSnet MCP server: chain data, node checks, broadcast, faucet and a Waystone wallet for the
// Bitcoin Post-Quantum Signet Test Network, over MCP Streamable HTTP (stateless, JSON responses).
// The network runs Hashstone (BIP 360 P2MR outputs, and tapscript leaf version 0xc2) and, from block
// 4800, Waystone (witness v3 outputs with Wayscript leaves). Test coins only.
//
// The wallet_* tools run the same WebAssembly core as https://wallet.shrincsnet.com (wallet/core).
// They are stateless: the caller passes the wallet secrets with each call, and nothing is stored or
// logged here.

import http from 'node:http';
import { readFileSync } from 'node:fs';
import { createHash, webcrypto } from 'node:crypto';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { z } from 'zod';
import * as wasm from './pkg/wallet_core.js';

const HERE = new URL('.', import.meta.url).pathname;
const PORT = Number(process.env.PORT ?? 8090);
const HOST = process.env.HOST ?? '127.0.0.1';
const API = process.env.API_URL ?? 'http://127.0.0.1:8999/api/v1';
const FAUCET = process.env.FAUCET_URL ?? 'http://127.0.0.1:8081';
const RPC_URL = process.env.RPC_URL ?? 'http://127.0.0.1:38332/';
const RPC_USER = process.env.RPC_USER ?? 'explorer';
const RPC_PASS = process.env.CREDENTIALS_DIRECTORY
  ? readFileSync(`${process.env.CREDENTIALS_DIRECTORY}/rpcpass`, 'utf8').trim()
  : process.env.RPC_PASS ?? '';
const FAUCET_TOKEN = (() => {
  if (process.env.CREDENTIALS_DIRECTORY) {
    try { return readFileSync(`${process.env.CREDENTIALS_DIRECTORY}/mcptoken`, 'utf8').trim(); } catch {}
  }
  return process.env.FAUCET_TOKEN ?? '';
})();
const LLMS_FULL = readFileSync(process.env.LLMS_FULL ?? `${HERE}llms-full.txt`, 'utf8');
const VERSION = '2.1.0';
const TREE_DEPTH = 64; // SHRINCS tree of new wallets: 65 stateful signatures, as in the web wallet
const BACKUP_FORMAT = 'shrincsnet-wallet-backup';
wasm.initSync({ module: readFileSync(`${HERE}pkg/wallet_core_bg.wasm`) });

const HASHSTONE_SUMMARY = 'Hashstone is the working name of the joint proposal of BIP 360 and bip-tapscript-c2. '
  + 'P2MR outputs (BIP 360): witness v2 with a 32-byte program, the Merkle root of a script tree; no key path; leaves run at every depth of the tree, a one-leaf tree included. '
  + 'Leaf version 0xc2, in Taproot script paths and in P2MR: BIP 342 tapscript where OP_CHECKSIG, OP_CHECKSIGVERIFY and OP_CHECKSIGADD select the scheme by public key length: '
  + '32 bytes secp256k1 (BIP 340, key_version 0x00), 48 bytes SHRINCS (BIP 363, key_version 0x03, context "bitcoin/tapscript"), 66 bytes P-521 Schnorr (bip-p521-schnorr packed66, key_version 0x04); other sizes but 0 are unknown key types. '
  + 'Stack elements and pushes up to 6000 bytes. Each non-empty signature is charged to the validation weight budget: 50 secp256k1, 160 stateful SHRINCS, 750 stateless SHRINCS (first byte 255), 201 P-521. '
  + 'The signature message is BIP 342\'s with leaf version 0xc2 in tapleaf_hash and the key type\'s key_version. Leaf version 0xc0 is unchanged; no opcode is added.';

const WAYSTONE_SUMMARY = 'Witness v3 outputs whose program is the Merkle root of a script tree: OP_3 <32-byte root>, bech32m tb1r… addresses. No key path. '
  + 'Witness: <stack items...> <script> <control block> [annex]; the control block is the leaf version (the whole first byte, no parity bit) and the 32-byte Merkle branch hashes. '
  + 'Leaf version 0xc2 is Wayscript, the only one defined: a key is a key type byte and the keys of its schemes, one per bit (0x01 secp256k1, 0x02 P-521 by BIP-Schnorr-secp521r1, 0x40 SHRINCS), and a signature is theirs in that order and a mandatory hash type byte. '
  + 'In a hybrid key each later scheme signs hash_TapCombine(message || previous signature). SHRINCS uses the context "bitcoin0". '
  + 'Signatures cost 50 (secp256k1), 131 (P-521) and their size (SHRINCS) of a budget of the serialized witness size. The signature message differs from BIP 342\'s: see doc/waystone.md in the node\'s repository. '
  + 'The drafts use witness v2; SHRINCSnet uses v3 because Hashstone has other rules for v2 and leaf version 0xc2.';

const NETWORK = {
  name: 'SHRINCSnet - Bitcoin Post-Quantum Signet Test Network',
  chain: 'signet (custom)',
  signetchallenge: '512103ccf12d97810579693a7dc0b44666bd89cb6b04a7f08a01cf10bceb2388d94c9a51ae',
  signetblocktime: 150,
  testactivationheight: ['hashstone@1', 'waystone@4800'],
  hashstone_activation_height: 1,
  waystone_activation_height: 4800,
  magic: '792cf696',
  p2p_port: 38333,
  address_hrp: 'tb',
  p2mr_address_prefix: 'tb1z',
  waystone_address_prefix: 'tb1r',
  endpoints: {
    homepage: 'https://shrincsnet.com',
    explorer: 'https://mempool.shrincsnet.com',
    rest_api: 'https://mempool.shrincsnet.com/api',
    electrum: 'ssl://electrs.shrincsnet.com:50002',
    electrum_wss: 'wss://shrincsnet.com/electrum-websocket',
    p2p_seed: 'shrincsnet.com:38333',
    faucet: 'https://faucet.shrincsnet.com',
    web_wallet: 'https://wallet.shrincsnet.com',
    mcp: 'https://mcp.shrincsnet.com/mcp',
    llms_txt: 'https://shrincsnet.com/llms.txt',
  },
  repositories: [
    { repo: 'https://github.com/shrincsnet/bitcoin-dev', branch: 'waystone-hashstone', role: 'node: bitcoin-hashstone/bitcoin#7 (Hashstone reference implementation, Bitcoin Core 32.99) plus -signetblocktime (shrincsnet/bitcoin-dev#130) and Waystone in witness v3' },
    { repo: 'https://github.com/shrincsnet/mempool', branch: 'waystone-hashstone', role: 'explorer (mempool v3.3.2 + P2MR, Hashstone and Waystone)' },
    { repo: 'https://github.com/shrincsnet/bdk-dev', branch: 'waystone-hashstone', role: 'Waystone signing in Rust (crates/wayscript), used by the wallets' },
    { repo: 'https://github.com/shrincsnet/web', branch: 'waystone-hashstone', role: 'homepage, faucet, wallets and this MCP server' },
  ],
  proposal: {
    name: 'Hashstone',
    url: 'https://hashstone.org/',
    bip_360: 'https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki',
    bip_tapscript_c2: 'https://github.com/bitcoin-hashstone/bips/blob/hashstone/bip-tapscript-c2.md',
    bip_p521_schnorr: 'https://github.com/bitcoin-hashstone/bips/blob/hashstone/bip-p521-schnorr.md',
    bip_draft_pr: 'https://github.com/bitcoin-hashstone/bips/pull/4',
    shrincs_bip_363: 'https://github.com/bitcoin/bips/pull/2407',
    reference_implementation: 'https://github.com/bitcoin-hashstone/bitcoin/pull/7',
    discussion: 'https://delvingbitcoin.org/t/hashstone-hashcover-p-521/3835',
    deployment: 'one buried deployment, "hashstone", active from height 1 on SHRINCSnet (testactivationheight=hashstone@1)',
    summary: HASHSTONE_SUMMARY,
    relay: 'Policy: witness stack items up to 5778 bytes (a stateless SHRINCS signature with its hash type) are standard in 0xc2 leaves; 0xc0 keeps the 80-byte limit. Unknown key types, OP_SUCCESSx, annexes, undefined leaf versions and spends before activation are non-standard.',
    signing: 'No wallet signs Hashstone spends (the wallets here make Waystone outputs). Sign with the node\'s test framework (test/functional/feature_tapscript_c2.py, feature_p2mr.py, feature_p521_tapscript.py; test_framework/crypto/shrincs.py, test_framework/p521.py, TaprootSignatureMsg with leaf_ver=0xc2 and key_version 0, 3 or 4) and check with test_transaction before broadcast_transaction.',
  },
  waystone: {
    name: 'Waystone',
    discussion: 'https://delvingbitcoin.org/t/waystone-updates/4108',
    bip_wayscript: 'https://github.com/BitcoinWaystone/bips/pull/1',
    bip_waystone: 'https://github.com/BitcoinWaystone/bips/pull/2',
    bip_schnorr_secp521r1: 'https://github.com/BitcoinWaystone/bips/pull/3',
    implementation: 'https://github.com/shrincsnet/bitcoin-dev/blob/waystone-hashstone/doc/waystone.md',
    deployment: 'a second buried deployment, "waystone", active from height 4800 on SHRINCSnet (testactivationheight=waystone@4800). Before it anyone can spend these outputs.',
    summary: WAYSTONE_SUMMARY,
    relay: 'Policy: witness stack items up to 5973 bytes are standard in Wayscript leaves. Unknown key types, OP_SUCCESSx, annexes and other leaf versions are non-standard.',
    key_types: {
      '0x01': { schemes: 'secp256k1', pushed_key_bytes: 33, signature_bytes: 65 },
      '0x02': { schemes: 'P-521', pushed_key_bytes: 67, signature_bytes: 132 },
      '0x03': { schemes: 'secp256k1 + P-521', pushed_key_bytes: 99, signature_bytes: 196 },
      '0x40': { schemes: 'SHRINCS', pushed_key_bytes: 49, signature_bytes: '549-4616 stateful, 5778 stateless' },
      '0x41': { schemes: 'secp256k1 + SHRINCS', pushed_key_bytes: 81, signature_bytes: 'SHRINCS + 64' },
      '0x42': { schemes: 'P-521 + SHRINCS', pushed_key_bytes: 115, signature_bytes: 'SHRINCS + 131' },
      '0x43': { schemes: 'secp256k1 + P-521 + SHRINCS', pushed_key_bytes: 147, signature_bytes: 'SHRINCS + 195' },
    },
    signing: 'The wallet_* tools and https://wallet.shrincsnet.com sign Waystone spends. For your own scripts use crates/wayscript in shrincsnet/bdk-dev (Rust) or test/functional/test_framework/waystone.py in the node\'s repository (Python).',
  },
  leaf_versions: {
    '0xc0': 'BIP 342 tapscript, unchanged: 32-byte secp256k1 keys; any other non-empty key size is an unknown type; 520-byte elements. In P2MR it runs at every depth.',
    '0xc2': 'bip-tapscript-c2: OP_CHECKSIG* with 32-byte secp256k1, 48-byte SHRINCS or 66-byte P-521 keys; elements up to 6000 bytes; weight 50 / 160 stateful or 750 stateless / 201 per signature. In Taproot script paths and in P2MR.',
    '0xc2 in witness v3': 'Wayscript, in Waystone outputs: see waystone',
    other: 'undefined: valid without running the script (anyone who knows it can spend), non-standard',
  },
  key_types_0xc2: {
    secp256k1: { key_bytes: 32, key_version: '0x00', signature_bytes: '64 (+1 hash type)', weight: 50 },
    shrincs: { key_bytes: 48, key_version: '0x03', signature_bytes: 'stateful 548-4615, stateless 5777 (+1 hash type)', weight: '160 stateful, 750 stateless' },
    p521: { key_bytes: 66, key_version: '0x04', signature_bytes: '132 (+1 hash type)', weight: 201 },
  },
};

// ---- backends --------------------------------------------------------------------------------

class UserError extends Error {}

async function api(path, opts = {}) {
  const r = await fetch(API + path, { ...opts, signal: AbortSignal.timeout(20_000) });
  const body = await r.text();
  if (!r.ok) throw new UserError(`explorer API ${r.status}: ${body.slice(0, 300) || r.statusText}`);
  return body;
}
const apiJson = async (path) => JSON.parse(await api(path));

const RPC_ALLOWED = new Set(['getblockchaininfo', 'getnetworkinfo', 'getconnectioncount', 'getmempoolinfo',
  'getdeploymentinfo', 'decoderawtransaction', 'decodescript', 'testmempoolaccept',
  'getdescriptorinfo', 'validateaddress', 'gettxspendingprevout', 'getrawtransaction']);

async function rpc(method, ...params) {
  if (!RPC_ALLOWED.has(method)) throw new Error(`RPC ${method} not allowed`);
  const r = await fetch(RPC_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Basic ' + Buffer.from(`${RPC_USER}:${RPC_PASS}`).toString('base64') },
    body: JSON.stringify({ jsonrpc: '1.0', id: 'mcp', method, params }),
    signal: AbortSignal.timeout(20_000),
  });
  const j = await r.json().catch(() => ({ error: { message: `HTTP ${r.status}` } }));
  if (j.error) throw new UserError(`node: ${j.error.message}`);
  return j.result;
}

// ---- helpers ---------------------------------------------------------------------------------

const ok = (data) => ({ content: [{ type: 'text', text: typeof data === 'string' ? data : JSON.stringify(data, null, 2) }] });
const fail = (e) => ({ isError: true, content: [{ type: 'text', text: e instanceof UserError || e?.name === 'ZodError' ? e.message : `Error: ${e?.message ?? e}` }] });
const wrap = (fn) => async (args, extra) => { try { return ok(await fn(args, extra)); } catch (e) { return fail(e); } };

const TXID = z.string().regex(/^[0-9a-fA-F]{64}$/, 'a 64-character hex txid');
const HEX = z.string().regex(/^([0-9a-fA-F]{2})+$/, 'hex');
const ADDRESS = z.string().min(14).max(120).describe('Signet address (tb1r… for Waystone, tb1z… for P2MR)');

// The (leaf version, script hex) of a script path spend, or null. In Taproot the lowest bit of the
// control byte is a parity, in P2MR it is always set, and in Waystone it is part of the version.
function scriptPath(witness, waystone = false) {
  const w = [...(witness ?? [])];
  if (w.length > 2 && w[w.length - 1].startsWith('50')) w.pop(); // annex
  if (w.length < 2 || !w[w.length - 1]) return null;
  return { ver: parseInt(w[w.length - 1].slice(0, 2), 16) & (waystone ? 0xff : 0xfe), script: w[w.length - 2] };
}

// The operations of a script (hex): [opcode, size of its push, first byte of its push], until the end or a truncated push.
function* scriptOps(hex) {
  const b = Buffer.from(hex, 'hex');
  for (let i = 0; i < b.length;) {
    const op = b[i++];
    let size = 0;
    if (op >= 0x01 && op <= 0x4b) size = op;
    else if (op >= 0x4c && op <= 0x4e) {
      const n = op === 0x4c ? 1 : op === 0x4d ? 2 : 4;
      if (i + n > b.length) return;
      size = b.readUIntLE(i, n);
      i += n;
    }
    if (i + size > b.length) return;
    i += size;
    yield [op, size, size ? b[i - size] : 0];
  }
}

// Key types pushed directly before OP_CHECKSIG, OP_CHECKSIGVERIFY or OP_CHECKSIGADD in a leaf script
// of version 0xc2, by key size (bip-tapscript-c2). In leaf version 0xc0 these sizes are unknown types.
const KEY_TYPES = { 32: 'secp256k1', 48: 'shrincs', 66: 'p521' };
const KEY_ORDER = ['secp256k1', 'shrincs', 'p521'];
function c2KeyTypes(hex) {
  const found = new Set();
  let prev = 0;
  for (const [op, size] of scriptOps(hex)) {
    if ((op === 0xac || op === 0xad || op === 0xba) && KEY_TYPES[prev]) found.add(KEY_TYPES[prev]);
    prev = size;
  }
  return found;
}

// The same for a Wayscript leaf, by the key type byte: a hybrid key counts for each of its schemes.
const WAYSCRIPT_SCHEMES = [[0x01, 'secp256k1', 32], [0x02, 'p521', 66], [0x40, 'shrincs', 48]];
function wayscriptKeyTypes(hex) {
  const found = new Set();
  let prev = [0, 0, 0];
  for (const o of scriptOps(hex)) {
    const [, size, type] = prev;
    const schemes = WAYSCRIPT_SCHEMES.filter(([bit]) => type & bit);
    if ((o[0] === 0xac || o[0] === 0xad || o[0] === 0xba) && type && !(type & ~0x43)
      && size === schemes.reduce((n, [, , bytes]) => n + bytes, 1)) for (const [, name] of schemes) found.add(name);
    prev = o;
  }
  return found;
}

// The kind of each Taproot, P2MR or Waystone input, as in the homepage feed: p2mr_c2, p2mr_c0,
// p2mr_0xNN, p2mr_unknown, taproot_c2 (Taproot key path and 0xc0 spends are not listed), waystone,
// waystone_0xNN, waystone_unknown.
function inputKind(v) {
  const type = v.prevout?.scriptpubkey_type;
  if (type === 'v3_waystone') {
    const sp = scriptPath(v.witness, true);
    if (!sp) return { kind: 'waystone_unknown' };
    return { kind: sp.ver === 0xc2 ? 'waystone' : `waystone_0x${sp.ver.toString(16).padStart(2, '0')}`, sp };
  }
  if (type !== 'v2_p2mr' && type !== 'v1_p2tr') return null;
  const sp = v.witness?.length ? scriptPath(v.witness) : null;
  if (type === 'v2_p2mr') {
    if (!sp) return { kind: 'p2mr_unknown' };
    return { kind: { 0xc2: 'p2mr_c2', 0xc0: 'p2mr_c0' }[sp.ver] ?? `p2mr_0x${sp.ver.toString(16).padStart(2, '0')}`, sp };
  }
  return sp?.ver === 0xc2 ? { kind: 'taproot_c2', sp } : null;
}

function summarizeTx(t) {
  const p2mrOut = t.vout.filter((o) => o.scriptpubkey_type === 'v2_p2mr').length;
  const waystoneOut = t.vout.filter((o) => o.scriptpubkey_type === 'v3_waystone').length;
  const spends = {}, waystoneSpends = {}, keys = new Set(), waystoneKeys = new Set();
  for (const v of t.vin) {
    const k = inputKind(v);
    if (!k) continue;
    if (k.kind.startsWith('waystone')) {
      waystoneSpends[k.kind] = (waystoneSpends[k.kind] ?? 0) + 1;
      if (k.kind === 'waystone') for (const key of wayscriptKeyTypes(k.sp.script)) waystoneKeys.add(key);
      continue;
    }
    spends[k.kind] = (spends[k.kind] ?? 0) + 1;
    if (k.sp?.ver === 0xc2) for (const key of c2KeyTypes(k.sp.script)) keys.add(key);
  }
  return {
    txid: t.txid, size: t.size, weight: t.weight, vsize: Math.ceil(t.weight / 4), fee: t.fee,
    status: t.status, inputs: t.vin.length, outputs: t.vout.length,
    hashstone: { p2mr_outputs: p2mrOut, spends, c2_key_types: KEY_ORDER.filter((k) => keys.has(k)) },
    waystone: { outputs: waystoneOut, spends: waystoneSpends, key_types: KEY_ORDER.filter((k) => waystoneKeys.has(k)) },
    explorer: `https://mempool.shrincsnet.com/tx/${t.txid}`,
  };
}

// The explorer backend (mempool, Electrum mode) lists an address's transactions newest first,
// mempool first, 10 per page, and continues after any txid with ?after_txid=. (There is no
// /txs/chain/ route in this mode.)
const TX_PAGE = 10;
async function addressTxPage(address, after) {
  return apiJson(`/address/${address}/txs${after ? `?after_txid=${after}` : ''}`);
}
// Up to `limit` transactions after `after` (or from the newest), and whether more follow.
async function addressTxsFrom(address, after, limit) {
  const out = [], seen = new Set();
  let cursor = after, more = true;
  while (out.length < limit && more) {
    const page = await addressTxPage(address, cursor);
    const fresh = page.filter((t) => !seen.has(t.txid));
    fresh.forEach((t) => seen.add(t.txid));
    out.push(...fresh);
    more = page.length >= TX_PAGE && fresh.length > 0;
    cursor = page[page.length - 1]?.txid;
  }
  return { txs: out.slice(0, limit), more: more || out.length > limit };
}
// Busy addresses have hundreds of UTXOs: a full list can be ~200 kB of tool output. Return the
// largest coins and totals instead; callers can ask for more.
const UTXO_LIMIT = z.number().int().min(0).max(500).default(25).describe('UTXOs to list, largest first');
const TX_LIMIT = z.number().int().min(0).max(25).default(10).describe('Transactions to list, newest first');
function capUtxos(utxos, limit, valueOf = (u) => u.value) {
  const sorted = [...utxos].sort((a, b) => Number(valueOf(b)) - Number(valueOf(a)));
  return { utxo_count: utxos.length, utxo_total_sats: utxos.reduce((n, u) => n + Number(valueOf(u)), 0),
    utxos: sorted.slice(0, limit), ...(utxos.length > limit ? { utxos_truncated: true } : {}) };
}

// ---- wallet ----------------------------------------------------------------------------------

const WALLET_MAX_TXS = 500;
const KINDS = ['pqc', 'hybrid', 'pqc_secp256k1', 'hybrid_secp256k1'];
const SECP256K1_KINDS = new Set(['pqc_secp256k1', 'hybrid_secp256k1']);

// Kept deliberately small: it is repeated in four tool schemas that every client loads. The wallet
// core validates each field (lengths, hex, key validity) when the wallet is opened.
const SECRETS = z.object({
  design: z.literal('waystone', 'these secrets are of a wallet for SHRINCSnet\'s first chain, which no longer exists'),
  kind: z.enum(KINDS), shrincs_seed: z.string(), structure: z.string(), p521_secret: z.string(),
  secp256k1_secret: z.string().optional(),
}).describe('The secrets object from wallet_create or wallet_import_backup, passed back unchanged.');

function openWallet(secrets) {
  try { return new wasm.WalletCore(secrets); } catch (e) { throw new UserError(`bad wallet secrets: ${e.message}`); }
}

async function syncWallet(core) {
  const address = core.address();
  const [height, hash, { txs, more }] = await Promise.all([api('/blocks/tip/height'), api('/blocks/tip/hash'), addressTxsFrom(address, undefined, WALLET_MAX_TXS)]);
  if (more) throw new UserError(`the wallet has more than ${WALLET_MAX_TXS} transactions, which is too many for these tools: use https://wallet.shrincsnet.com`);
  const now = Math.floor(Date.now() / 1000);
  const tip = { height: Number(height), hash: hash.trim() };
  const data = await Promise.all(txs.map(async (t) => ({
    hex: (await api(`/tx/${t.txid}/hex`)).trim(),
    block: t.status.confirmed ? { height: t.status.block_height, hash: t.status.block_hash } : null,
    block_time: t.status.confirmed ? t.status.block_time : null,
    seen: now,
    prevouts: t.vin.filter((v) => v.prevout).map((v) => ({ txid: v.txid, vout: v.vout, value: v.prevout.value, script_hex: v.prevout.scriptpubkey })),
  })));
  core.apply({ tip, txs: data });
  // The explorer indexes new mempool transactions a few seconds late. Ask the node which of the
  // wallet's coins its mempool already spends, and add those spends (and their change, which may
  // be spent in turn) so coin selection never builds on a coin that is already spent.
  const known = new Set(txs.map((t) => t.txid));
  for (let round = 0; round < 10; round++) {
    const coins = core.utxos().map((u) => { const [txid, vout] = u.outpoint.split(':'); return { txid, vout: Number(vout) }; });
    if (!coins.length) break;
    const spends = await rpc('gettxspendingprevout', coins);
    const missing = [...new Set(spends.map((x) => x.spendingtxid).filter((id) => id && !known.has(id)))];
    if (!missing.length) break;
    for (const id of missing) {
      known.add(id);
      data.push({ hex: await rpc('getrawtransaction', id), block: null, block_time: null, seen: now, prevouts: [] });
    }
    core.apply({ tip, txs: data });
  }
  return Number(height);
}

function walletInfo(core, secrets) {
  const k = core.keyInfo();
  const size = { 0x02: 132, 0x03: 196 };
  const names = (t) => WAYSCRIPT_SCHEMES.filter(([bit]) => t & bit).map(([, name]) => name).join(' + ');
  const leaves = Object.fromEntries(k.leaves.map((l) => [l.leaf, { signs_with: names(l.key_type), key_type: `0x${l.key_type.toString(16).padStart(2, '0')}`,
    ...(size[l.key_type] ? { signature_bytes: size[l.key_type] } : {}), script: l.script, control_block: l.control_block }]));
  return { kind: secrets.kind, address: k.address, script_pubkey: k.script_pubkey, leaves,
    shrincs_pubkey: k.shrincs_pubkey, p521_pubkey: k.p521_pubkey, ...(k.secp256k1_pubkey ? { secp256k1_pubkey: k.secp256k1_pubkey } : {}),
    stateful_capacity: k.stateful_capacity };
}

const b64 = (u8) => Buffer.from(u8).toString('base64');
async function aesKey(passphrase, salt, iterations) {
  const base = await webcrypto.subtle.importKey('raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  return webcrypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

// ---- faucet ----------------------------------------------------------------------------------

async function solveFaucetPow() {
  const { challenge, bits } = await (await fetch(`${FAUCET}/api/challenge`, { signal: AbortSignal.timeout(10_000) })).json();
  for (let n = 0; ; n++) {
    const h = createHash('sha256').update(`${challenge}:${n}`).digest();
    let z = 0; for (const byte of h) { if (byte === 0) { z += 8; continue; } z += Math.clz32(byte) - 24; break; }
    if (z >= bits) return { challenge, nonce: String(n) };
    if (n % 50_000 === 0) await new Promise((r) => setImmediate(r));
  }
}

// ---- usage metrics ---------------------------------------------------------------------------
// Per tool: calls, errors, total milliseconds and total response bytes. Never arguments (wallet
// secrets pass through here). Served in Prometheus text format on /metrics, localhost only.
const STATS = new Map();
const HTTP_STATS = { requests: 0, parse_errors: 0 };
function record(tool, ms, isError, bytes) {
  const s = STATS.get(tool) ?? { calls: 0, errors: 0, ms: 0, bytes: 0 };
  s.calls++; s.errors += isError ? 1 : 0; s.ms += ms; s.bytes += bytes; STATS.set(tool, s);
  console.log(`tool=${tool} ms=${Math.round(ms)} ok=${!isError} bytes=${bytes}`);
}
function metricsText() {
  const lines = ['# TYPE mcp_tool_calls_total counter', '# TYPE mcp_tool_errors_total counter',
    '# TYPE mcp_tool_duration_ms_total counter', '# TYPE mcp_tool_response_bytes_total counter'];
  for (const [t, s] of STATS) {
    lines.push(`mcp_tool_calls_total{tool="${t}"} ${s.calls}`, `mcp_tool_errors_total{tool="${t}"} ${s.errors}`,
      `mcp_tool_duration_ms_total{tool="${t}"} ${Math.round(s.ms)}`, `mcp_tool_response_bytes_total{tool="${t}"} ${s.bytes}`);
  }
  lines.push(`mcp_http_requests_total ${HTTP_STATS.requests}`, `mcp_http_parse_errors_total ${HTTP_STATS.parse_errors}`);
  return lines.join('\n') + '\n';
}
function withMetrics(server) {
  const register = server.registerTool.bind(server);
  server.registerTool = (name, config, cb) => register(name, config, async (args, extra) => {
    const t0 = performance.now();
    const result = await cb(args, extra);
    record(name, performance.now() - t0, !!result?.isError, (result?.content ?? []).reduce((n, c) => n + (c.text?.length ?? 0), 0));
    return result;
  });
  return server;
}

// ---- server ----------------------------------------------------------------------------------

function buildServer(clientIp) {
  const server = withMetrics(new McpServer(
    { name: 'shrincsnet', title: 'SHRINCSnet', version: VERSION, websiteUrl: 'https://shrincsnet.com' },
    { instructions: `SHRINCSnet is a custom Bitcoin signet running two post-quantum proposals side by side. (1) Hashstone, from height 1: Pay-to-Merkle-Root outputs (BIP 360, witness v2, tb1z… addresses) and tapscript leaf version 0xc2, in Taproot and P2MR, where OP_CHECKSIG* take 32-byte secp256k1, 48-byte SHRINCS (post-quantum, hash-based) or 66-byte P-521 Schnorr keys. (2) Waystone, from height 4800: witness v3 outputs (tb1r… addresses) with Wayscript leaves, whose keys have a type byte and can combine the three schemes. network_info has the rules (proposal, waystone, leaf_versions, key_types_0xc2) and live status (hashstone_deployment, waystone_deployment). Test coins only; the code is unreviewed.
The wallet_* tools make and spend Waystone outputs: wallet_create → faucet_claim to its address → wait for a block (150 s) → wallet_status → wallet_send. SHRINCS signing is stateful: each stateful signature uses a one-time counter that must never be reused. wallet_send signs statelessly (larger, ~5.8 kB) unless you pass shrincs_counter. No wallet signs Hashstone spends: use the node's test framework (network_info proposal.signing), check with test_transaction, then broadcast_transaction.
Limits: 2 requests per second per client IP (bursts of 20); over it you get HTTP 429, so call tools one at a time and retry after a short pause. Address data is cached for up to 10 s. get_address lists the 25 largest UTXOs and 10 newest transactions by default (raise utxo_limit / tx_limit, page with after_txid).
Read the resource shrincsnet://docs/llms-full.txt for the consensus rules and APIs.` },
  ));

  const ro = { readOnlyHint: true, openWorldHint: true };

  // -- network --
  server.registerTool('network_info', {
    title: 'Network info',
    description: 'Network parameters, endpoints, repositories, the Hashstone and Waystone rules (leaf versions, key types, relay, how to sign), and live status (tip height, peers, mempool, both deployments).',
    inputSchema: {}, annotations: ro,
  }, wrap(async () => {
    const [chain, net, dep, mem] = await Promise.all([rpc('getblockchaininfo'), rpc('getnetworkinfo'),
      rpc('getdeploymentinfo').catch(() => null), rpc('getmempoolinfo')]);
    return { ...NETWORK, status: {
      height: chain.blocks, best_block: chain.bestblockhash, median_time: chain.mediantime, node_version: net.subversion,
      peers: net.connections, mempool: { txs: mem.size, vbytes: mem.bytes },
      hashstone_deployment: dep?.deployments?.hashstone ?? { type: 'buried', active: chain.blocks + 1 >= NETWORK.hashstone_activation_height, height: NETWORK.hashstone_activation_height, note: 'node does not report it (not a Hashstone node)' },
      waystone_deployment: dep?.deployments?.waystone ?? { type: 'buried', active: chain.blocks + 1 >= NETWORK.waystone_activation_height, height: NETWORK.waystone_activation_height, note: 'node does not report it (not a Waystone node)' } } };
  }));

  server.registerTool('get_tip', {
    title: 'Chain tip', description: 'Current block height and hash.', inputSchema: {}, annotations: ro,
  }, wrap(async () => ({ height: Number(await api('/blocks/tip/height')), hash: (await api('/blocks/tip/hash')).trim() })));

  server.registerTool('get_block', {
    title: 'Get block',
    description: 'A block by height or hash, with a page of its transaction ids.',
    inputSchema: {
      height: z.number().int().min(0).optional().describe('Block height'),
      hash: z.string().regex(/^[0-9a-f]{64}$/).optional().describe('Block hash'),
      start_index: z.number().int().min(0).default(0).describe('First transaction index (pages of 25)'),
    }, annotations: ro,
  }, wrap(async ({ height, hash, start_index }) => {
    if (hash == null && height == null) throw new UserError('give height or hash');
    hash ??= (await api(`/block-height/${height}`)).trim();
    const [b, txids] = await Promise.all([apiJson(`/block/${hash}`), apiJson(`/block/${hash}/txids`)]);
    return { ...b, txids: txids.slice(start_index, start_index + 25), txids_total: txids.length, explorer: `https://mempool.shrincsnet.com/block/${hash}` };
  }));

  server.registerTool('get_recent_blocks', {
    title: 'Recent blocks', description: 'The 10 most recent blocks, or 10 ending at a given height.',
    inputSchema: { start_height: z.number().int().min(0).optional() }, annotations: ro,
  }, wrap(async ({ start_height }) => (await apiJson(`/blocks${start_height != null ? '/' + start_height : ''}`))
    .map((b) => ({ height: b.height, id: b.id, timestamp: b.timestamp, tx_count: b.tx_count, size: b.size, weight: b.weight }))));

  server.registerTool('get_transaction', {
    title: 'Get transaction',
    description: 'A transaction by txid: inputs with prevouts and witnesses, outputs, status, plus a Hashstone summary: P2MR outputs, input counts by kind (p2mr_c2, p2mr_c0, taproot_c2, p2mr_0xNN for other leaf versions) and the key types in the 0xc2 leaves it spends (secp256k1, shrincs, p521; by the size of the key pushed before OP_CHECKSIG*), and a Waystone summary: outputs, spends (waystone, or waystone_0xNN for other leaf versions) and the schemes of the keys in the Wayscript leaves spent.',
    inputSchema: { txid: TXID, include_hex: z.boolean().default(false), include_witnesses: z.boolean().default(false).describe('Include full witness stacks (SHRINCS signatures are up to ~6 kB)') }, annotations: ro,
  }, wrap(async ({ txid, include_hex, include_witnesses }) => {
    const t = await apiJson(`/tx/${txid}`);
    const out = { summary: summarizeTx(t), vin: t.vin.map((v) => ({ txid: v.txid, vout: v.vout, prevout: v.prevout, sequence: v.sequence,
      witness: include_witnesses ? v.witness : v.witness?.map((w) => w.length > 200 ? `<${w.length / 2} bytes>` : w) })), vout: t.vout, locktime: t.locktime, version: t.version };
    if (include_hex) out.hex = (await api(`/tx/${txid}/hex`)).trim();
    return out;
  }));

  server.registerTool('get_address', {
    title: 'Get address',
    description: 'Balance, UTXO count and total, the largest UTXOs and the newest transactions of an address. Page older confirmed transactions with after_txid.',
    inputSchema: { address: ADDRESS, utxo_limit: UTXO_LIMIT, tx_limit: TX_LIMIT,
      after_txid: TXID.optional().describe('Continue after this txid (next_after_txid of the previous call)') }, annotations: ro,
  }, wrap(async ({ address, utxo_limit, tx_limit, after_txid }) => {
    const [a, utxo, page] = await Promise.all([apiJson(`/address/${address}`), utxo_limit ? apiJson(`/address/${address}/utxo`) : null,
      tx_limit ? addressTxsFrom(address, after_txid, tx_limit) : { txs: [], more: false }]);
    const c = a.chain_stats, m = a.mempool_stats;
    const list = page.txs;
    return { address, balance_sats: { confirmed: c.funded_txo_sum - c.spent_txo_sum, mempool_delta: m.funded_txo_sum - m.spent_txo_sum },
      tx_count: c.tx_count + m.tx_count,
      ...(utxo ? capUtxos(utxo, utxo_limit) : {}),  // utxo_limit 0: skip the list (the backend has no UTXO count)
      transactions: list.map(summarizeTx),
      ...(page.more && list.length ? { next_after_txid: list[list.length - 1].txid } : {}),
      explorer: `https://mempool.shrincsnet.com/address/${address}` };
  }));

  server.registerTool('get_recent_p2mr_transactions', {
    title: 'Recent post-quantum transactions',
    description: 'The newest Hashstone and Waystone transactions (the list shown on shrincsnet.com): ones that create P2MR outputs, spend them (kinds p2mr_c2, p2mr_c0, p2mr_0xNN), or spend a Taproot leaf of version 0xc2 (kind taproot_c2), with the key types of the 0xc2 leaves spent (keys: secp256k1, shrincs, p521), and ones that create (waystone_outputs) or spend (kind waystone) Waystone outputs.',
    inputSchema: { limit: z.number().int().min(1).max(50).default(20) }, annotations: ro,
  }, wrap(async ({ limit }) => {
    const j = JSON.parse(readFileSync('/run/p2mr-feed/p2mr-recent.json', 'utf8'));
    return { updated: j.updated, tip: j.tip, txs: j.txs.slice(0, limit) };
  }));

  server.registerTool('get_mempool', {
    title: 'Mempool', description: 'Mempool size and recommended fee rates (sat/vB).', inputSchema: {}, annotations: ro,
  }, wrap(async () => {
    const [m, fees] = await Promise.all([apiJson('/mempool'), apiJson('/fees/recommended')]);
    return { count: m.count, vsize: m.vsize, total_fee: m.total_fee, recommended_fees_sat_vb: fees };
  }));

  // -- node checks --
  server.registerTool('decode_transaction', {
    title: 'Decode transaction', description: 'Decode a raw transaction with the SHRINCSnet node (decoderawtransaction).',
    inputSchema: { hex: HEX }, annotations: { readOnlyHint: true },
  }, wrap(async ({ hex }) => rpc('decoderawtransaction', hex)));

  server.registerTool('decode_script', {
    title: 'Decode script', description: 'Decode a hex script with the node (decodescript).', inputSchema: { hex: HEX }, annotations: { readOnlyHint: true },
  }, wrap(async ({ hex }) => rpc('decodescript', hex)));

  server.registerTool('test_transaction', {
    title: 'Test transaction',
    description: 'Check whether raw transactions would be accepted by the node (consensus and policy, including P2MR, Waystone and 0xc2 leaves with secp256k1, SHRINCS and P-521 keys) without broadcasting (testmempoolaccept).',
    inputSchema: { hex: z.array(HEX).min(1).max(25).describe('Raw transactions, parents first') }, annotations: { readOnlyHint: true },
  }, wrap(async ({ hex }) => rpc('testmempoolaccept', hex)));

  server.registerTool('validate_address', {
    title: 'Validate address', description: 'Check an address with the node (validateaddress).', inputSchema: { address: z.string().max(120) }, annotations: { readOnlyHint: true },
  }, wrap(async ({ address }) => rpc('validateaddress', address)));

  server.registerTool('broadcast_transaction', {
    title: 'Broadcast transaction', description: 'Broadcast a raw transaction to the network. Returns the txid.',
    inputSchema: { hex: HEX }, annotations: { destructiveHint: false, idempotentHint: true, openWorldHint: true },
  }, wrap(async ({ hex }) => {
    const txid = (await api('/tx', { method: 'POST', body: hex })).trim();
    return { txid, explorer: `https://mempool.shrincsnet.com/tx/${txid}` };
  }));

  // -- faucet --
  server.registerTool('faucet_info', {
    title: 'Faucet info', description: 'Faucet balance, limits and recent claims.', inputSchema: {}, annotations: ro,
  }, wrap(async () => {
    const j = await (await fetch(`${FAUCET}/api/info`, { signal: AbortSignal.timeout(10_000) })).json();
    delete j.network;
    return j;
  }));

  server.registerTool('faucet_claim', {
    title: 'Claim from faucet',
    description: 'Send test coins from the faucet to an address; no proof of work needed from you. Rate-limited per client IP and per address (cooldown, daily cap); see faucet_info.',
    inputSchema: { address: ADDRESS, sats: z.number().int().min(10_000).max(100_000_000).default(10_000_000) },
    annotations: { destructiveHint: false, openWorldHint: true },
  }, wrap(async ({ address, sats }) => {
    // With the localhost token the faucet skips its proof of work for MCP claims. Without it (token
    // not provisioned on this host), solve the proof of work here, as before.
    let body = { address, sats };
    if (!FAUCET_TOKEN) body = { ...body, ...(await solveFaucetPow()) };
    const r = await fetch(`${FAUCET}/api/claim`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-For': clientIp,
        ...(FAUCET_TOKEN ? { 'X-Faucet-Token': FAUCET_TOKEN } : {}),
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(90_000),
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new UserError(`faucet: ${j.error ?? `HTTP ${r.status}`}`);
    return { ...j, sats, address, explorer: `https://mempool.shrincsnet.com/tx/${j.txid}`, note: 'Confirms in the next block (about 150 s).' };
  }));

  // -- wallet --
  server.registerTool('wallet_create', {
    title: 'Create Waystone wallet',
    description: `New Waystone wallet: one tb1r address (witness v3) with a PQC leaf and an ECC leaf, each <key> OP_CHECKSIG.
S = SHRINCS, P = P-521, X = secp256k1. kind "pqc": S | P. "hybrid": P+S (key type 0x42) | P. "pqc_secp256k1": S | X+P. "hybrid_secp256k1": X+P+S (0x43) | X+P (0x03). A key of several schemes needs all of their signatures.
Returns the secrets: keep them and pass them to the other wallet_* tools (nothing is stored here). ${TREE_DEPTH + 1} stateful SHRINCS signatures (counters 0–${TREE_DEPTH}), then stateless only.`,
    inputSchema: { kind: z.enum(KINDS).default('pqc') }, annotations: { readOnlyHint: true, openWorldHint: false },
  }, wrap(async ({ kind }) => {
    const secp256k1Seed = SECP256K1_KINDS.has(kind) ? webcrypto.getRandomValues(new Uint8Array(32)) : undefined;
    const secrets = wasm.newSecrets(kind, TREE_DEPTH, webcrypto.getRandomValues(new Uint8Array(48)), webcrypto.getRandomValues(new Uint8Array(66)), secp256k1Seed);
    const core = openWallet(secrets);
    try { return { secrets, ...walletInfo(core, secrets), next_shrincs_counter: 0, faucet: `https://faucet.shrincsnet.com/?address=${core.address()}` }; } finally { core.free(); }
  }));

  server.registerTool('wallet_status', {
    title: 'Wallet status', description: 'Address, leaves (keys, scripts, control blocks), balance, the largest UTXOs and the newest transactions of a wallet.',
    inputSchema: { secrets: SECRETS, utxo_limit: UTXO_LIMIT, tx_limit: TX_LIMIT }, annotations: ro,
  }, wrap(async ({ secrets, utxo_limit, tx_limit }) => {
    const core = openWallet(secrets);
    try {
      const tip = await syncWallet(core);
      const txs = core.transactions();
      return { ...walletInfo(core, secrets), tip, balance_sats: core.balance(), ...capUtxos(core.utxos(), utxo_limit),
        tx_count: txs.length, transactions: txs.slice(0, tx_limit) };
    } finally { core.free(); }
  }));

  server.registerTool('wallet_send', {
    title: 'Send from wallet',
    description: `Build, sign, check against the node's rules and (by default) broadcast a payment.
leaf "pqc": SHRINCS, plus P-521 (and secp256k1) for hybrid kinds. leaf "ecc": P-521 (plus secp256k1 for *_secp256k1 kinds); small, not quantum-resistant. wallet_status "leaves" shows the exact keys.
Without shrincs_counter SHRINCS signs statelessly (5,777 B, always safe). With shrincs_counter N, inputs use counters N, N+1, … (548–1,563 B): never reuse a counter; continue from next_shrincs_counter.`,
    inputSchema: {
      secrets: SECRETS,
      to: ADDRESS,
      amount_sats: z.number().int().min(330).optional().describe('Amount to send; omit with send_all'),
      send_all: z.boolean().default(false).describe('Send the whole balance, less the fee'),
      fee_rate: z.number().min(1).max(10_000).optional().describe('sat/vB; default: the explorer\'s half-hour estimate'),
      leaf: z.enum(['pqc', 'ecc']).default('pqc'),
      shrincs_counter: z.number().int().min(0).max(TREE_DEPTH).optional().describe('First unused stateful SHRINCS counter (pqc only); omit for stateless'),
      broadcast: z.boolean().default(true).describe('false: return the signed transaction without broadcasting'),
    },
    annotations: { destructiveHint: true, openWorldHint: true },
  }, wrap(async ({ secrets, to, amount_sats, send_all, fee_rate, leaf, shrincs_counter, broadcast }) => {
    if (!send_all && amount_sats == null) throw new UserError('give amount_sats or send_all');
    if (!wasm.WalletCore.isValidAddress(to)) throw new UserError('not a valid signet address');
    if (leaf === 'ecc' && shrincs_counter != null) throw new UserError('shrincs_counter only applies to leaf "pqc"');
    const core = openWallet(secrets);
    try {
      await syncWallet(core);
      fee_rate ??= Math.max(1, (await apiJson('/fees/recommended')).halfHourFee ?? 1);
      const counter = leaf === 'pqc' && shrincs_counter != null ? BigInt(shrincs_counter) : undefined;
      const built = core.build(to, BigInt(send_all ? 0 : amount_sats), send_all, fee_rate, leaf, counter);
      const reserved = counter == null ? [] : Array.from({ length: built.inputs }, (_, i) => counter + BigInt(i)).filter((c) => c <= BigInt(TREE_DEPTH));
      const signed = core.sign(built.psbt, leaf, BigUint64Array.from(reserved), webcrypto.getRandomValues(new Uint8Array(32)));
      const used = signed.counters_used.map(Number);
      const result = {
        txid: signed.txid, amount_sats: send_all ? built.amount : amount_sats, fee_sats: signed.fee, fee_rate_sat_vb: Number(signed.fee_rate.toFixed(2)),
        vsize: signed.vsize, inputs: built.inputs, leaf, signatures: signed.signatures,
        shrincs_counters_used: used,
        next_shrincs_counter: leaf === 'pqc' && counter != null ? (used.length ? Math.max(...used) + 1 : shrincs_counter) : shrincs_counter ?? null,
        broadcast,
      };
      if (leaf === 'pqc' && counter != null && used.length < built.inputs) result.note = 'Stateful counters ran out; the remaining inputs were signed statelessly.';
      if (broadcast) {
        await api('/tx', { method: 'POST', body: signed.tx_hex });
        result.explorer = `https://mempool.shrincsnet.com/tx/${signed.txid}`;
      } else {
        result.hex = signed.tx_hex;
        const [check] = await rpc('testmempoolaccept', [signed.tx_hex]);
        result.node_check = check.allowed ? { allowed: true } : { allowed: false, reject_reason: check['reject-reason'], details: check['reject-details'] };
        if (used.length) result.warning = 'Counters in shrincs_counters_used are now spent even though this transaction was not broadcast. Never reuse them.';
      }
      return result;
    } finally { core.free(); }
  }));

  server.registerTool('wallet_export_backup', {
    title: 'Export web wallet backup',
    description: 'Encrypt wallet secrets into a backup file (JSON) that https://wallet.shrincsnet.com can restore. A restored wallet signs PQC statelessly.',
    inputSchema: { secrets: SECRETS, passphrase: z.string().min(10) }, annotations: { readOnlyHint: true, openWorldHint: false },
  }, wrap(async ({ secrets, passphrase }) => {
    const core = openWallet(secrets);
    try {
      const k = core.keyInfo();
      const salt = webcrypto.getRandomValues(new Uint8Array(16)), iv = webcrypto.getRandomValues(new Uint8Array(12));
      const ct = new Uint8Array(await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv }, await aesKey(passphrase, salt, 600_000), new TextEncoder().encode(JSON.stringify(secrets))));
      return { format: BACKUP_FORMAT, version: 2, design: 'waystone', network: 'shrincsnet-signet', created: new Date().toISOString(), kind: secrets.kind,
        structure: secrets.structure, address: k.address, shrincs_pubkey: k.shrincs_pubkey,
        note: 'The SHRINCS signing state is deliberately not part of this file. A wallet restored from it signs statelessly.',
        kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations: 600_000, salt: b64(salt) }, cipher: { name: 'AES-GCM', iv: b64(iv) }, ciphertext: b64(ct) };
    } finally { core.free(); }
  }));

  server.registerTool('wallet_import_backup', {
    title: 'Import web wallet backup',
    description: 'Decrypt a backup file from https://wallet.shrincsnet.com and return the wallet secrets. The SHRINCS state is unknown after a restore: sign statelessly (omit shrincs_counter).',
    inputSchema: { backup: z.object({ format: z.literal(BACKUP_FORMAT), kdf: z.object({ salt: z.string(), iterations: z.number().int().min(1).max(1_000_000) }).passthrough(),
      cipher: z.object({ iv: z.string() }).passthrough(), ciphertext: z.string() }).passthrough(), passphrase: z.string() },
    annotations: { readOnlyHint: true, openWorldHint: false },
  }, wrap(async ({ backup, passphrase }) => {
    let secrets;
    try {
      const key = await aesKey(passphrase, Buffer.from(backup.kdf.salt, 'base64'), backup.kdf.iterations);
      secrets = JSON.parse(new TextDecoder().decode(await webcrypto.subtle.decrypt({ name: 'AES-GCM', iv: Buffer.from(backup.cipher.iv, 'base64') }, key, Buffer.from(backup.ciphertext, 'base64'))));
    } catch { throw new UserError('wrong passphrase, or the backup is damaged'); }
    const core = openWallet(secrets);
    try { return { secrets, ...walletInfo(core, secrets), next_shrincs_counter: null, note: 'Restored: sign statelessly (omit shrincs_counter).' }; } finally { core.free(); }
  }));

  // -- resources --
  server.registerResource('llms-full', 'shrincsnet://docs/llms-full.txt', {
    title: 'SHRINCSnet documentation', description: 'Consensus rules, endpoints, APIs, node setup and wallets.', mimeType: 'text/markdown',
  }, async (uri) => ({ contents: [{ uri: uri.href, mimeType: 'text/markdown', text: LLMS_FULL }] }));

  server.registerResource('network', 'shrincsnet://network', {
    title: 'Network parameters', description: 'Static network parameters, endpoints and repositories.', mimeType: 'application/json',
  }, async (uri) => ({ contents: [{ uri: uri.href, mimeType: 'application/json', text: JSON.stringify(NETWORK, null, 2) }] }));

  // -- prompts --
  server.registerPrompt('hashstone_tour', {
    title: 'Tour the Hashstone network', description: 'Read the rules, check the deployment, and look at recent Hashstone spends.',
  }, () => ({ messages: [{ role: 'user', content: { type: 'text', text:
    'Using the shrincsnet tools: call network_info and summarize the Hashstone rules (P2MR outputs, leaf version 0xc2 and its three key types, validation weights, relay limits) and whether the hashstone deployment is active. Then call get_recent_p2mr_transactions, pick the newest spend of a 0xc2 leaf if there is one, and explain it with get_transaction (which key types its leaf uses and how large its witness items are).' } }] }));

  server.registerPrompt('waystone_tour', {
    title: 'Try a Waystone spend', description: 'Create a wallet, fund it, and spend through both leaves.',
  }, () => ({ messages: [{ role: 'user', content: { type: 'text', text:
    'Using the shrincsnet tools: check with network_info that the waystone deployment is active. Create a wallet of kind hybrid, claim 0.001 sBTC from the faucet to it, wait for it to confirm (blocks every ~150 s; poll wallet_status), then send 10,000 sats back to the wallet\'s own address twice: through the pqc leaf with shrincs_counter 0, and through the ecc leaf. Compare the sizes and fees, and explain both witnesses with get_transaction.' } }] }));

  return server;
}

// ---- HTTP ------------------------------------------------------------------------------------

const LANDING = `SHRINCSnet MCP server ${VERSION}

Endpoint: https://mcp.shrincsnet.com/mcp  (MCP Streamable HTTP, no auth)

Claude Code:  claude mcp add --transport http shrincsnet https://mcp.shrincsnet.com/mcp
Other clients: add a remote/HTTP MCP server with the URL above.

Docs for LLMs: https://shrincsnet.com/llms.txt
Network: https://shrincsnet.com
`;

function readBody(req, limit = 1 << 20) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => { size += c.length; if (size > limit) { reject(new Error('too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

const httpServer = http.createServer(async (req, res) => {
  const path = req.url.split('?')[0];
  if (path === '/' && req.method === 'GET') { res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' }); return res.end(LANDING); }
  if (path === '/healthz') { res.writeHead(200); return res.end('ok'); }
  if (path === '/metrics' && !req.headers['x-real-ip'] && ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(req.socket.remoteAddress)) {
    res.writeHead(200, { 'Content-Type': 'text/plain; version=0.0.4' }); return res.end(metricsText());
  }
  if (path !== '/mcp') { res.writeHead(404); return res.end('not found'); }
  if (req.method !== 'POST') {
    res.writeHead(405, { Allow: 'POST', 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32000, message: 'Method not allowed: this server is stateless, use POST.' }, id: null }));
  }
  HTTP_STATS.requests++;
  let body;
  try { body = JSON.parse(await readBody(req)); } catch {
    HTTP_STATS.parse_errors++;
    res.writeHead(400, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32700, message: 'Parse error' }, id: null }));
  }
  const clientIp = String(req.headers['x-real-ip'] ?? req.socket.remoteAddress);
  const server = buildServer(clientIp);
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
  res.on('close', () => { transport.close(); server.close(); });
  try {
    await server.connect(transport);
    await transport.handleRequest(req, res, body);
  } catch (e) {
    console.error('request failed:', e);
    if (!res.headersSent) { res.writeHead(500, { 'Content-Type': 'application/json' }); res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32603, message: 'Internal error' }, id: null })); }
  }
});

httpServer.listen(PORT, HOST, () => console.log(`shrincsnet-mcp ${VERSION} on http://${HOST}:${PORT}/mcp`));

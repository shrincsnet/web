// SHRINCSnet MCP server: chain data, node checks, broadcast, faucet and a P2MR wallet for the
// Bitcoin Post-Quantum Signet Test Network, over MCP Streamable HTTP (stateless, JSON responses).
//
// Wallet tools run the same WebAssembly core as https://wallet.shrincsnet.com (bdk-dev feat/p2mr).
// They are stateless: the caller passes the wallet secrets with each call, and nothing is stored or
// logged here. Test coins only.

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
const VERSION = '1.2.2';
const TREE_DEPTH = 64;
const BACKUP_FORMAT = 'shrincsnet-wallet-backup';

wasm.initSync({ module: readFileSync(`${HERE}pkg/wallet_core_bg.wasm`) });

const NETWORK = {
  name: 'SHRINCSnet - Bitcoin Post-Quantum Signet Test Network',
  chain: 'signet (custom)',
  signetchallenge: '512103e315631984f5d5cbe7e95fe0cf05e9807e90a951c63fa4c01935e59286fb612551ae',
  signetblocktime: 150,
  testactivationheight: 'p2mr@1',
  hashcover_activation_height: 1850,
  magic: '2dae4e98',
  p2p_port: 38333,
  address_hrp: 'tb',
  p2mr_address_prefix: 'tb1z',
  tripwire_address: 'tb1zd8qd9ha9sult899pgpjqd7lqwfnsjkta98djs533e084rcpuhhpqye7xhs',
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
    { repo: 'https://github.com/shrincsnet/bitcoin-dev', branch: '26-12-08-p2mr-shrincs-p521', role: 'node (Bitcoin Core v32.1 + P2MR, SHRINCS, P-521, Tripwire, and HashCover: OP_CHECKSHRINCS*, tapscript P2MR leaves, merged in https://github.com/shrincsnet/bitcoin-dev/pull/2)' },
    { repo: 'https://github.com/shrincsnet/rust-miniscript-dev', branch: 'p2mr', role: 'mr() descriptors (incl. secp256k1 hybrid keys hybrid(S,P,X) and p521(P,X)), PSBT fields' },
    { repo: 'https://github.com/shrincsnet/bdk-dev', branch: 'feat/p2mr', role: 'wallet: SHRINCS, P-521 and secp256k1 hybrid signers' },
    { repo: 'https://github.com/shrincsnet/mempool', branch: '26-12-08-p2mr-shrincs-p521', role: 'explorer (mempool v3.3.2 + P2MR)' },
  ],
  proposals: {
    delving: { name: 'Design for a Bitcoin cryptography upgrade (Delving Bitcoin)', url: 'https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338', active_from: 1,
      summary: 'P2MR (witness v2) leaf versions 0xc2 (PQC: SHRINCS and hybrids, typed keys) and 0xc4 (ECC: P-521, + secp256k1), and a Tripwire that disables 0xc4. One-leaf trees of these versions are anyone-can-spend.' },
    hashcover: { name: 'HashCover', url: 'https://hashcover.org/', bip: 'https://github.com/bitcoin/bips/compare/master...bitcoin-hashcover:bips:p2mr-checkshrincs', reference: 'https://github.com/bitcoin-hashcover/bitcoin/tree/p2mr-checkshrincs', active_from: 1850,
      summary: 'OP_CHECKSHRINCS (0xd2), OP_CHECKSHRINCSVERIFY (0xd3), OP_CHECKSHRINCSADD (0xd4) in BIP 342 tapscript: Taproot script paths (witness v1) and P2MR leaves of version 0xc0, which run tapscript at every depth (one-leaf trees included). Keys: bare 48-byte SHRINCS keys. Signature: SHRINCS over the BIP 342 sighash with key_version 0x03 and context "bitcoin/tapscript"; the first byte fixes its length (5777 if 255, else stateful 548-4619), one more byte is the hash type. Weight 75 stateful / 750 stateless. Scripts with the opcodes may have witness items > 520 bytes, consumed but never copied. Hybrids are scripts, e.g. <x-only key> OP_CHECKSIGVERIFY <shrincs key> OP_CHECKSHRINCS.' },
    how_both: 'Both use P2MR as witness v2 with the same output and control block and split the leaf versions: 0xc0 HashCover, 0xc2/0xc4 Delving. One output can mix leaves of both. HashCover\'s reference leaves 0xc2/0xc4 undefined; here they keep the Delving rules. The Tripwire disables 0xc4 only.',
    relay: 'SHRINCSnet policy: in a 0xc0 spend (Taproot or P2MR) whose script contains OP_CHECKSHRINCS*, witness items up to 5778 bytes are standard so SHRINCS signatures relay (the HashCover BIP keeps the 80-byte tapscript limit).',
    hashcover_signing: 'Not in the wallet tools yet. Sign with the bitcoin-dev test framework (test/functional/feature_hashcover.py, feature_hashcover_p2mr.py, test_framework/crypto/shrincs.py) and check with test_transaction before broadcast_transaction.',
  },
  leaf_versions: { '0xc0': 'HashCover (from height 1850): BIP 342 tapscript with secp256k1 x-only keys (OP_CHECKSIG*) and 48-byte SHRINCS keys (OP_CHECKSHRINCS*), at every depth including a one-leaf tree; not affected by the Tripwire. Before 1850: undefined (anyone can spend)', '0xc2': 'PQC: SHRINCS (key type 0x01, 49 B), SHRINCS+P-521 hybrid (0x03, 115 B) or SHRINCS+P-521+secp256k1 hybrid (0x07, 147 B: 07‖shrincs‖p521‖secp256k1 x-only). Signature: [secp256k1 64 B ‖] [P-521 132 B ‖] SHRINCS ‖ mandatory sighash byte, weakest first, each part signing sighash ‖ the parts before it; key_version = the key type byte. Not affected by the Tripwire', '0xc4': 'ECC: P-521 Schnorr, 66 B keys, 132/133 B signatures (key_version 0x00), or P-521+secp256k1 hybrid, 98 B keys (p521‖secp256k1 x-only), 196/197 B signatures secp256k1(64)‖P-521(132)[‖sighash] with the P-521 part signing sighash ‖ secp256k1 sig (key_version 0x06); both disabled once the Tripwire trips' },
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
  'getp2mrtripwireinfo', 'getdeploymentinfo', 'decoderawtransaction', 'decodescript', 'testmempoolaccept',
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
const ADDRESS = z.string().min(14).max(120).describe('Signet address (tb1z… for P2MR)');

// The (leaf version, script hex) of a script path spend, or null.
function scriptPath(witness) {
  const w = [...(witness ?? [])];
  if (w.length > 2 && w[w.length - 1].startsWith('50')) w.pop(); // annex
  if (w.length < 2 || !w[w.length - 1]) return null;
  return { ver: parseInt(w[w.length - 1].slice(0, 2), 16) & 0xfe, script: w[w.length - 2] };
}

// Whether a script (hex) contains OP_CHECKSHRINCS, OP_CHECKSHRINCSVERIFY or OP_CHECKSHRINCSADD (HashCover).
function usesCheckShrincs(hex) {
  const b = Buffer.from(hex, 'hex');
  for (let i = 0; i < b.length;) {
    const op = b[i++];
    if (op >= 0xd2 && op <= 0xd4) return true;
    if (op >= 0x01 && op <= 0x4b) i += op;
    else if (op >= 0x4c && op <= 0x4e) {
      const n = op === 0x4c ? 1 : op === 0x4d ? 2 : 4;
      if (i + n > b.length) return false;
      i += n + b.readUIntLE(i, n);
    }
  }
  return false;
}

function summarizeTx(t) {
  const p2mrOut = t.vout.filter((o) => o.scriptpubkey_type === 'v2_p2mr').length;
  const spends = new Set();
  let taprootCheckShrincs = 0;
  for (const v of t.vin) {
    const sp = v.witness?.length ? scriptPath(v.witness) : null;
    if (!sp) continue;
    if (v.prevout?.scriptpubkey_type === 'v2_p2mr') {
      spends.add({ 0xc0: 'hashcover (0xc0)', 0xc2: 'pqc (0xc2)', 0xc4: 'ecc (0xc4)' }[sp.ver] ?? `leaf 0x${sp.ver.toString(16)}`);
    } else if (v.prevout?.scriptpubkey_type === 'v1_p2tr' && sp.ver === 0xc0 && usesCheckShrincs(sp.script)) {
      taprootCheckShrincs++;
    }
  }
  return {
    txid: t.txid, size: t.size, weight: t.weight, vsize: Math.ceil(t.weight / 4), fee: t.fee,
    status: t.status, inputs: t.vin.length, outputs: t.vout.length,
    p2mr: { outputs: p2mrOut, spends: [...spends] },
    ...(taprootCheckShrincs ? { hashcover_taproot_inputs: taprootCheckShrincs } : {}),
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
// Every transaction of an address, for wallet sync (wallets are small; capped for safety).
async function addressTxs(address, max = 2000) {
  const { txs, more } = await addressTxsFrom(address, undefined, max);
  if (more) throw new UserError(`this address has more than ${max} transactions; too many to sync here`);
  return txs;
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

const KINDS = ['pqc', 'hybrid', 'pqc_secp256k1', 'hybrid_secp256k1'];
const SECP256K1_KINDS = new Set(['pqc_secp256k1', 'hybrid_secp256k1']);

// Kept deliberately small: it is repeated in four tool schemas that every client loads. The wallet
// core validates each field (lengths, hex, key validity) when the wallet is opened.
const SECRETS = z.object({
  kind: z.enum(KINDS), shrincs_seed: z.string(), structure: z.string(), p521_secret: z.string(),
  secp256k1_secret: z.string().optional(),
}).describe('The secrets object from wallet_create or wallet_import_backup, passed back unchanged.');

function openWallet(secrets) {
  try { return new wasm.WalletCore(secrets); } catch (e) { throw new UserError(`bad wallet secrets: ${e.message}`); }
}

async function syncWallet(core) {
  const address = core.address();
  const [height, hash, txs] = await Promise.all([api('/blocks/tip/height'), api('/blocks/tip/hash'), addressTxs(address)]);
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
  const spends = txs.flatMap((t) => t.vin.map((v) => ({ txid: t.txid, witness: v.witness })));
  // The explorer indexes new mempool transactions a few seconds late. Ask the node which of the
  // wallet's coins its mempool already spends, and add those spends (and their change, which may
  // be spent in turn) so coin selection never builds on a coin that is already spent.
  const known = new Set(txs.map((t) => t.txid));
  for (let round = 0; round < 10; round++) {
    const coins = core.utxos().map((u) => { const [txid, vout] = u.outpoint.split(':'); return { txid, vout: Number(vout) }; });
    if (!coins.length) break;
    const spent = await rpc('gettxspendingprevout', coins);
    const missing = [...new Set(spent.map((x) => x.spendingtxid).filter((id) => id && !known.has(id)))];
    if (!missing.length) break;
    for (const id of missing) {
      known.add(id);
      const hex = await rpc('getrawtransaction', id);
      data.push({ hex, block: null, block_time: null, seen: now, prevouts: [] });
      spends.push(...(await rpc('decoderawtransaction', hex)).vin.map((v) => ({ txid: id, witness: v.txinwitness })));
    }
    core.apply({ tip, txs: data });
  }
  return { tip: Number(height), spends };
}

// The stateful SHRINCS counters this wallet has already signed with, as far as the network has
// seen. A stateful signature names its one-time leaf (SHRINCS BIP 0.2.0, shrincs_verify): byte 0
// is the leaf height (255 = stateless), then R (16 B) and the big-endian leaf index. In an
// unbalanced tree of depth d, counter c < d signs at depth c + 1 with index 1, and counter d at
// depth d with index 0; in a balanced tree the counter is the index. This cannot see a counter
// that signed a transaction which was never broadcast.
const SHRINCS_SIG_OFFSET = { pqc: 0, pqc_secp256k1: 0, hybrid: 132, hybrid_secp256k1: 196 }; // after P-521 / secp256k1 parts
function shrincsCounterOf(sigHex, secrets) {
  const sig = Buffer.from(sigHex ?? '', 'hex').subarray(SHRINCS_SIG_OFFSET[secrets.kind]);
  if (!sig.length || sig[0] === 255) return null;
  const [shape, treeDepth] = Buffer.from(secrets.structure, 'hex');
  const depth = 255 - sig[0], indexSize = Math.ceil(Math.min(depth, 64) / 8);
  if (sig.length < 17 + indexSize) return null;
  const index = BigInt(`0x${sig.subarray(17, 17 + indexSize).toString('hex')}`);
  if (shape === 1) return Number(index);
  return index === 0n ? treeDepth : depth - 1;
}
// { used: Map(counter → first txid seen with it), next: the lowest counter above all of them }.
function seenShrincsCounters(spends, secrets, shrincsPubkey) {
  const used = new Map();
  for (const { txid, witness } of spends) {
    const sp = witness?.length ? scriptPath(witness) : null;
    if (sp?.ver !== 0xc2 || !sp.script.includes(shrincsPubkey)) continue;
    const c = shrincsCounterOf(witness[0], secrets);
    if (c != null && !used.has(c)) used.set(c, txid);
  }
  return { used, next: used.size ? Math.max(...used.keys()) + 1 : 0 };
}

// What each leaf of each wallet kind signs with.
const LEAVES = {
  pqc: { pqc: 'shrincs(S): SHRINCS (key type 0x01, 49 B key)', ecc: 'p521(P): P-521 (66 B key, 132 B signature); invalid after the Tripwire trips' },
  hybrid: { pqc: 'hybrid(S,P): P-521 ‖ SHRINCS (key type 0x03, 115 B key)', ecc: 'p521(P): P-521 (66 B key, 132 B signature); invalid after the Tripwire trips' },
  pqc_secp256k1: { pqc: 'shrincs(S): SHRINCS (key type 0x01, 49 B key)', ecc: 'p521(P,X): secp256k1 ‖ P-521 (98 B key, 196 B signature); invalid after the Tripwire trips' },
  hybrid_secp256k1: { pqc: 'hybrid(S,P,X): secp256k1 ‖ P-521 ‖ SHRINCS (key type 0x07, 147 B key)', ecc: 'p521(P,X): secp256k1 ‖ P-521 (98 B key, 196 B signature); invalid after the Tripwire trips' },
};

function walletInfo(core, secrets) {
  const k = core.keyInfo();
  return { kind: secrets.kind, address: k.address, descriptor: k.descriptor, leaves: LEAVES[secrets.kind],
    shrincs_pubkey: k.shrincs_pubkey, p521_pubkey: k.p521_pubkey, ...(k.secp256k1_pubkey ? { secp256k1_pubkey: k.secp256k1_pubkey } : {}),
    stateful_capacity: k.stateful_capacity };
}

const b64 = (u8) => Buffer.from(u8).toString('base64');
async function aesKey(passphrase, salt, iterations) {
  const base = await webcrypto.subtle.importKey('raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  return webcrypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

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
    { instructions: `SHRINCSnet is a custom Bitcoin signet running two post-quantum soft-fork proposals side by side. (1) The Delving Bitcoin design (from height 1): Pay-to-Merkle-Root (P2MR, witness v2, tb1z… addresses) with SHRINCS (PQC, leaf 0xc2) and P-521 Schnorr (ECC, leaf 0xc4) signatures, hybrid keys that add P-521 and secp256k1 signatures (0xc2 key types 0x03/0x07, 98-byte 0xc4 keys), and a Tripwire that disables leaf 0xc4. (2) HashCover (from height 1850): OP_CHECKSHRINCS / OP_CHECKSHRINCSVERIFY / OP_CHECKSHRINCSADD in BIP 342 tapscript, in Taproot script paths and in P2MR leaves of version 0xc0. network_info has both (proposals). The wallet tools build and sign Delving-style wallets; HashCover spends are signed outside (see network_info proposals.hashcover_signing) and can be checked with test_transaction. Test coins only; the code is unreviewed.
Start with network_info. Typical flow: wallet_create → faucet_claim to its address → wait for a block (150 s) → wallet_status → wallet_send.
SHRINCS signing is stateful: each stateful signature uses a one-time counter that must never be reused. wallet_send signs statelessly (larger, ~5.8 kB) unless you pass shrincs_counter; if you do, track next_shrincs_counter from the result yourself and never pass the same counter twice for one wallet. If you lost track, wallet_status gives next_shrincs_counter from the wallet's broadcast transactions, and wallet_send refuses a counter that is already on chain; a counter that signed without broadcasting is invisible to both, so when unsure omit shrincs_counter.
Limits: 2 requests per second per client IP (bursts of 20); over it you get HTTP 429, so call tools one at a time and retry after a short pause. Address data is cached for up to 10 s. Use wallet_status for your own wallet rather than repeated get_address calls; get_address and wallet_status list the 25 largest UTXOs and 10 newest transactions by default (raise utxo_limit / tx_limit, page with after_txid).
Read the resource shrincsnet://docs/llms-full.txt for the consensus rules and APIs.` },
  ));

  const ro = { readOnlyHint: true, openWorldHint: true };

  // -- network --
  server.registerTool('network_info', {
    title: 'Network info',
    description: 'Network parameters, endpoints, repositories, the two proposals (Delving design, HashCover) and their leaf versions, and live status (tip height, peers, Tripwire, p2mr and hashcover deployments).',
    inputSchema: {}, annotations: ro,
  }, wrap(async () => {
    const [chain, net, tw, dep, mem] = await Promise.all([rpc('getblockchaininfo'), rpc('getnetworkinfo'), rpc('getp2mrtripwireinfo').catch((e) => ({ error: e.message })),
      rpc('getdeploymentinfo').catch(() => null), rpc('getmempoolinfo')]);
    return { ...NETWORK, status: {
      height: chain.blocks, best_block: chain.bestblockhash, median_time: chain.mediantime, node_version: net.subversion,
      peers: net.connections, mempool: { txs: mem.size, vbytes: mem.bytes }, tripwire: tw,
      p2mr_deployment: dep?.deployments?.p2mr ?? null,
      hashcover_deployment: dep?.deployments?.hashcover ?? { type: 'buried', active: chain.blocks + 1 >= NETWORK.hashcover_activation_height, height: NETWORK.hashcover_activation_height, note: 'node does not report it (not upgraded)' } } };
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
    description: 'A transaction by txid: inputs with prevouts and witnesses, outputs, status, plus a summary of its P2MR outputs, which leaf each P2MR input spent through (pqc 0xc2 / ecc 0xc4 / hashcover 0xc0), and how many Taproot inputs used OP_CHECKSHRINCS* (HashCover).',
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
    title: 'Recent P2MR transactions',
    description: 'The newest post-quantum transactions (the list shown on shrincsnet.com): ones that create P2MR outputs, spend them through the PQC (0xc2), ECC (0xc4) or HashCover (0xc0) leaf, or spend a Taproot leaf with OP_CHECKSHRINCS* (kind "checkshrincs").',
    inputSchema: { limit: z.number().int().min(1).max(50).default(20) }, annotations: ro,
  }, wrap(async ({ limit }) => {
    const j = JSON.parse(readFileSync('/run/p2mr-feed/p2mr-recent.json', 'utf8'));
    return { updated: j.updated, tip: j.tip, txs: j.txs.slice(0, limit) };
  }));

  server.registerTool('get_tripwire', {
    title: 'Tripwire status', description: 'Whether the Tripwire has tripped (after which spends through leaf 0xc4 / P-521 are invalid).',
    inputSchema: {}, annotations: ro,
  }, wrap(async () => ({ address: NETWORK.tripwire_address, ...(await rpc('getp2mrtripwireinfo')) })));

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
    description: 'Check whether raw transactions would be accepted by the node (consensus and policy, including P2MR, SHRINCS, P-521 and HashCover OP_CHECKSHRINCS* checks) without broadcasting (testmempoolaccept).',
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
    title: 'Create P2MR wallet',
    description: `New P2MR wallet: one tb1z address with a PQC leaf (0xc2) and an ECC leaf (0xc4).
kind "pqc": shrincs(S) | p521(P). "hybrid": hybrid(S,P) (key type 0x03) | p521(P). "pqc_secp256k1": shrincs(S) | p521(P,X). "hybrid_secp256k1": hybrid(S,P,X) (key type 0x07) | p521(P,X). S = SHRINCS, P = P-521, X = secp256k1; a hybrid leaf needs every listed signature.
Returns the secrets: keep them and pass them to the other wallet_* tools (nothing is stored here). ${TREE_DEPTH + 1} stateful SHRINCS signatures (counters 0–${TREE_DEPTH}), then stateless only.`,
    inputSchema: { kind: z.enum(KINDS).default('pqc') }, annotations: { readOnlyHint: true, openWorldHint: false },
  }, wrap(async ({ kind }) => {
    const secp256k1Seed = SECP256K1_KINDS.has(kind) ? webcrypto.getRandomValues(new Uint8Array(32)) : undefined;
    const secrets = wasm.newSecrets(kind, TREE_DEPTH, webcrypto.getRandomValues(new Uint8Array(48)), webcrypto.getRandomValues(new Uint8Array(64)), secp256k1Seed);
    const core = openWallet(secrets);
    try { return { secrets, ...walletInfo(core, secrets), next_shrincs_counter: 0, faucet: `https://faucet.shrincsnet.com/?address=${core.address()}` }; } finally { core.free(); }
  }));

  server.registerTool('wallet_status', {
    title: 'Wallet status', description: 'Address, descriptor, leaves, balance, the largest UTXOs and the newest transactions of a wallet. shrincs_counters_seen lists the stateful SHRINCS counters in this wallet\'s broadcast transactions and next_shrincs_counter is the first one above them (null: none left, sign statelessly); neither can see a counter that signed with broadcast false.',
    inputSchema: { secrets: SECRETS, utxo_limit: UTXO_LIMIT, tx_limit: TX_LIMIT }, annotations: ro,
  }, wrap(async ({ secrets, utxo_limit, tx_limit }) => {
    const core = openWallet(secrets);
    try {
      const { tip, spends } = await syncWallet(core);
      const txs = core.transactions();
      const info = walletInfo(core, secrets);
      const seen = seenShrincsCounters(spends, secrets, info.shrincs_pubkey);
      return { ...info, tip, balance_sats: core.balance(), ...capUtxos(core.utxos(), utxo_limit),
        shrincs_counters_seen: [...seen.used.keys()].sort((a, b) => a - b),
        next_shrincs_counter: seen.next < (info.stateful_capacity ?? 0) ? seen.next : null,
        tx_count: txs.length, transactions: txs.slice(0, tx_limit) };
    } finally { core.free(); }
  }));

  server.registerTool('wallet_send', {
    title: 'Send from wallet',
    description: `Build, sign, check against the node's rules and (by default) broadcast a payment.
leaf "pqc" (0xc2): SHRINCS, plus P-521 (and secp256k1) for hybrid kinds; not affected by the Tripwire. leaf "ecc" (0xc4): P-521 (plus secp256k1 for *_secp256k1 kinds); small, not quantum-resistant, invalid once the Tripwire trips. wallet_status "leaves" shows the exact keys.
Without shrincs_counter SHRINCS signs statelessly (5,777 B, always safe). With shrincs_counter N, inputs use counters N, N+1, … (548–1,563 B): never reuse a counter; continue from next_shrincs_counter. A counter at or below one already in this wallet's broadcast transactions is refused; omitting shrincs_counter is the safe default.`,
    inputSchema: {
      secrets: SECRETS,
      to: ADDRESS,
      amount_sats: z.number().int().min(330).optional().describe('Amount to send; omit with send_all'),
      send_all: z.boolean().default(false).describe('Send the whole balance, less the fee'),
      fee_rate: z.number().min(1).max(10_000).optional().describe('sat/vB; default: the explorer\'s half-hour estimate'),
      leaf: z.enum(['pqc', 'ecc']).default('pqc'),
      shrincs_counter: z.number().int().min(0).max(TREE_DEPTH).optional().describe('First unused stateful SHRINCS counter (pqc only); omit for stateless, which is the safe default'),
      broadcast: z.boolean().default(true).describe('false: return the signed transaction without broadcasting'),
    },
    annotations: { destructiveHint: true, openWorldHint: true },
  }, wrap(async ({ secrets, to, amount_sats, send_all, fee_rate, leaf, shrincs_counter, broadcast }) => {
    if (!send_all && amount_sats == null) throw new UserError('give amount_sats or send_all');
    if (!wasm.WalletCore.isValidAddress(to)) throw new UserError('not a valid signet address');
    if (leaf === 'ecc' && shrincs_counter != null) throw new UserError('shrincs_counter only applies to leaf "pqc"');
    const core = openWallet(secrets);
    try {
      const { spends } = await syncWallet(core);
      if (leaf === 'pqc' && shrincs_counter != null) {
        // Refuse a counter at or below one this wallet has already signed with: signing twice
        // with one counter leaks the one-time key, and the node cannot tell.
        const seen = seenShrincsCounters(spends, secrets, core.keyInfo().shrincs_pubkey);
        if (shrincs_counter < seen.next) {
          throw new UserError(seen.used.has(shrincs_counter)
            ? `shrincs_counter ${shrincs_counter} was already used by this wallet (transaction ${seen.used.get(shrincs_counter)}); signing with it again would leak the one-time key. Nothing was signed. Use shrincs_counter ${seen.next} or higher (see wallet_status next_shrincs_counter), or omit shrincs_counter to sign statelessly.`
            : `shrincs_counter ${shrincs_counter} is below a counter this wallet has already used (${seen.next - 1}), so it may have signed before. Nothing was signed. Use shrincs_counter ${seen.next} or higher (see wallet_status next_shrincs_counter), or omit shrincs_counter to sign statelessly.`);
        }
      }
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
      return { format: BACKUP_FORMAT, version: 1, network: 'shrincsnet-signet', created: new Date().toISOString(), kind: secrets.kind,
        structure: secrets.structure, address: k.address, descriptor: k.descriptor, shrincs_pubkey: k.shrincs_pubkey,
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
  server.registerPrompt('p2mr_walkthrough', {
    title: 'Try a P2MR spend', description: 'Create a wallet, fund it, and spend through both leaves.',
  }, () => ({ messages: [{ role: 'user', content: { type: 'text', text:
    'Using the shrincsnet tools: create a P2MR wallet, claim 0.001 sBTC from the faucet to it, wait for it to confirm (blocks every ~150 s; poll wallet_status), then send 20,000 sats back to the same address through the PQC leaf (leave shrincs_counter out, so the SHRINCS signature is stateless and no counter can be reused), and once that confirms send 10,000 sats through the ECC leaf. Report each txid, signature size and fee.' } }] }));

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

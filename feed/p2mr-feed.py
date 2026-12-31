#!/usr/bin/env python3
"""Writes the recent Hashstone and Waystone transactions of the signet to a JSON file.

Polls the local bitcoind every POLL seconds: new blocks (getblock verbosity 3, which
carries prevouts) and the mempool. A transaction is listed if it creates a P2MR (BIP 360,
witness v2) or Waystone (witness v3) output, spends one, or spends a Taproot leaf of version
0xc2 (bip-tapscript-c2). "outputs" counts its P2MR outputs, "waystone_outputs" its Waystone ones,
and "value" is the sum of both.

Each listed input has a kind in "spends":
  "p2mr_c2"     P2MR spend through a leaf of version 0xc2
  "p2mr_c0"     P2MR spend through a leaf of version 0xc0 (BIP 342 tapscript)
  "p2mr_0xNN"   P2MR spend through another leaf version (valid without running, non-standard)
  "p2mr_unknown" P2MR spend without a script path witness
  "taproot_c2"  Taproot script path spend through a leaf of version 0xc2
  "waystone"    Waystone spend through a Wayscript leaf (version 0xc2)
  "waystone_0xNN" Waystone spend through another leaf version (valid without running, non-standard)
  "waystone_unknown" Waystone spend without a script path witness
"keys" lists the key types found in the 0xc2 leaves the transaction spends, by the size of a
push directly before OP_CHECKSIG, OP_CHECKSIGVERIFY or OP_CHECKSIGADD: 32 bytes "secp256k1",
48 "shrincs", 66 "p521". Keys of 48 or 66 bytes mean nothing special in leaf version 0xc0.
Wayscript keys count by their key type byte, a hybrid key for each of its schemes.
"""
import base64, json, os, sys, time, urllib.request

RPC_URL = os.environ.get('RPC_URL', 'http://127.0.0.1:38332/')
RPC_USER = os.environ.get('RPC_USER', 'explorer')
OUT = os.environ.get('OUT', '/run/p2mr-feed/p2mr-recent.json')
POLL = int(os.environ.get('POLL', '10'))
KEEP = int(os.environ.get('KEEP', '25'))        # confirmed txs kept in the list
MAX_SCAN = int(os.environ.get('MAX_SCAN', '2000'))  # deepest first scan
P2MR = 'witness_v2_p2mr'
TAPROOT = 'witness_v1_taproot'
WAYSTONE = 'witness_v3_waystone'
LEAF_C0, LEAF_C2 = 0xc0, 0xc2
CHECKSIG = {0xac, 0xad, 0xba}  # OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGADD
KEY_TYPES = {32: 'secp256k1', 48: 'shrincs', 66: 'p521'}  # by key size, in leaf version 0xc2
WAYSCRIPT_SCHEMES = [(0x01, 'secp256k1', 32), (0x02, 'p521', 66), (0x40, 'shrincs', 48)]  # key type bit, name, size
KEY_ORDER = ['secp256k1', 'shrincs', 'p521']

pw = open(os.path.join(os.environ['CREDENTIALS_DIRECTORY'], 'rpcpass')).read().strip()
AUTH = 'Basic ' + base64.b64encode(f'{RPC_USER}:{pw}'.encode()).decode()


def rpc(method, *params):
    req = urllib.request.Request(RPC_URL, json.dumps({'id': 0, 'method': method, 'params': list(params)}).encode(),
                                 {'Authorization': AUTH, 'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=60) as r:
        res = json.load(r)
    if res.get('error'):
        raise RuntimeError(f"{method}: {res['error']}")
    return res['result']


def script_path(witness, mask=0xfe):
    """(leaf version, script bytes) of a script path spend, or None. The lowest bit of the control
    byte is no part of the version in Taproot and P2MR; Waystone uses the whole byte."""
    w = list(witness or [])
    if len(w) >= 2 and w[-1].startswith('50'):   # annex
        w.pop()
    if len(w) < 2 or not w[-1]:
        return None
    return int(w[-1][:2], 16) & mask, bytes.fromhex(w[-2])


def ops(script):
    """(opcode, its push) of each operation of a script, until the end or a truncated push."""
    i = 0
    while i < len(script):
        op = script[i]
        i += 1
        size = 0
        if 0x01 <= op <= 0x4b:
            size = op
        elif op in (0x4c, 0x4d, 0x4e):
            n = {0x4c: 1, 0x4d: 2, 0x4e: 4}[op]
            if i + n > len(script):
                return
            size = int.from_bytes(script[i:i + n], 'little')
            i += n
        if i + size > len(script):
            return
        i += size
        yield op, script[i - size:i]


def c2_key_types(script):
    """Key types pushed directly before OP_CHECKSIG* in a leaf script of version 0xc2."""
    found, prev = set(), b''
    for op, push in ops(script):
        if op in CHECKSIG and len(prev) in KEY_TYPES:
            found.add(KEY_TYPES[len(prev)])
        prev = push
    return found


def wayscript_key_types(script):
    """The schemes of the keys pushed directly before OP_CHECKSIG* in a Wayscript leaf."""
    found, prev = set(), b''
    for op, push in ops(script):
        if op in CHECKSIG and prev and prev[0] and not prev[0] & ~0x43:
            schemes = [(name, size) for bit, name, size in WAYSCRIPT_SCHEMES if prev[0] & bit]
            if len(prev) == 1 + sum(size for _, size in schemes):
                found |= {name for name, _ in schemes}
        prev = push
    return found


def classify(tx):
    outs = [o for o in tx['vout'] if o['scriptPubKey'].get('type') == P2MR]
    waystone_outs = [o for o in tx['vout'] if o['scriptPubKey'].get('type') == WAYSTONE]
    spends, keys = [], set()
    for i in tx['vin']:
        kind = i.get('prevout', {}).get('scriptPubKey', {}).get('type')
        if kind == WAYSTONE:
            sp = script_path(i.get('txinwitness'), 0xff)
            if sp is None:
                spends.append('waystone_unknown')
            elif sp[0] == LEAF_C2:
                spends.append('waystone')
                keys |= wayscript_key_types(sp[1])
            else:
                spends.append(f'waystone_0x{sp[0]:02x}')
            continue
        if kind not in (P2MR, TAPROOT):
            continue
        sp = script_path(i.get('txinwitness'))
        if kind == P2MR:
            if sp is None:
                spends.append('p2mr_unknown')
                continue
            spends.append({LEAF_C2: 'p2mr_c2', LEAF_C0: 'p2mr_c0'}.get(sp[0], f'p2mr_0x{sp[0]:02x}'))
        elif sp is not None and sp[0] == LEAF_C2:
            spends.append('taproot_c2')
        else:
            continue   # Taproot key path or 0xc0 leaf: nothing new
        if sp[0] == LEAF_C2:
            keys |= c2_key_types(sp[1])
    if not outs and not waystone_outs and not spends:
        return None
    fee = tx.get('fee')
    return {
        'txid': tx['txid'],
        'outputs': len(outs),
        'waystone_outputs': len(waystone_outs),
        'value': sum(round(o['value'] * 1e8) for o in outs + waystone_outs),
        'spends': spends,
        'keys': [k for k in KEY_ORDER if k in keys],
        'vsize': tx['vsize'],
        'fee': round(fee * 1e8) if fee is not None else None,
    }


hashes = {}       # height -> block hash already scanned
confirmed = {}    # height -> [entry, ...] in block order
mempool = {}      # txid -> entry or None (not listed)


def scan_blocks():
    tip = rpc('getblockcount')
    floor = max(0, tip - MAX_SCAN + 1)
    todo, h = [], tip
    while h >= floor and hashes.get(h) != (bh := rpc('getblockhash', h)):
        todo.append((h, bh))
        h -= 1
    for h in [h for h in hashes if h > tip]:      # chain got shorter
        hashes.pop(h); confirmed.pop(h, None)
    for h, bh in reversed(todo):
        b = rpc('getblock', bh, 3)
        found = []
        for tx in b['tx']:
            e = classify(tx)
            if e:
                e.update(height=h, time=b['time'])
                found.append(e)
        hashes[h] = bh
        if found:
            confirmed[h] = found
        else:
            confirmed.pop(h, None)
    # keep only the blocks holding the newest KEEP txs (and the hash cache bounded)
    n = 0
    for h in sorted(confirmed, reverse=True):
        if n >= KEEP:
            confirmed.pop(h)
        else:
            n += len(confirmed[h])
    for h in [h for h in hashes if h < tip - MAX_SCAN]:
        hashes.pop(h)
    return tip


def scan_mempool():
    now = int(time.time())
    txids = set(rpc('getrawmempool'))
    for t in list(mempool):
        if t not in txids:
            mempool.pop(t)
    for t in txids - mempool.keys():
        try:
            # mempool txs come without prevouts and fee: fill them in (the node has txindex)
            tx = rpc('getrawtransaction', t, 1)
            for i in tx['vin']:
                if 'txid' in i:
                    i['prevout'] = rpc('getrawtransaction', i['txid'], 1)['vout'][i['vout']]
            tx['fee'] = rpc('getmempoolentry', t)['fees']['base']
            e = classify(tx)
        except RuntimeError:
            continue   # left the mempool meanwhile
        if e:
            e.update(height=None, time=now)
        mempool[t] = e


def write(tip):
    pending = sorted((e for e in mempool.values() if e), key=lambda e: -e['time'])
    done = [e for h in sorted(confirmed, reverse=True) for e in reversed(confirmed[h])][:KEEP]
    data = {'updated': int(time.time()), 'tip': tip, 'txs': pending + done}
    tmp = OUT + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(data, f, separators=(',', ':'))
    os.chmod(tmp, 0o644)
    os.replace(tmp, OUT)


while True:
    try:
        tip = scan_blocks()
        scan_mempool()
        write(tip)
    except Exception as e:   # node restarting, timeout: try again next round
        print(f'p2mr-feed: {e}', file=sys.stderr, flush=True)
    time.sleep(POLL)

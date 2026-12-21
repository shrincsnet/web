#!/usr/bin/env python3
"""Writes the recent post-quantum transactions of the signet to a JSON file.

Polls the local bitcoind every POLL seconds: new blocks (getblock verbosity 3, which
carries prevouts) and the mempool. A transaction is listed if it creates a P2MR (segwit v2)
output, spends one, or spends a Taproot leaf whose script uses HashStone's OP_CHECKSHRINCS* or a
P-521 key (a 66-byte key before OP_CHECKSIG*, bip-p521-tapscript).
Each P2MR spend is classified by its leaf version: 0xc2 "pqc" and 0xc4 "ecc" (the Delving
Bitcoin design), 0xc0 "hashcover" (HashStone tapscript); a Taproot spend is "checkshrincs", or
"p521" if its script has a P-521 key and no OP_CHECKSHRINCS*.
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
CHECKSHRINCS = {0xd2, 0xd3, 0xd4}  # OP_CHECKSHRINCS, OP_CHECKSHRINCSVERIFY, OP_CHECKSHRINCSADD
CHECKSIG = {0xac, 0xad, 0xba}  # OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGADD
P521_KEY_SIZE = 66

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


def script_path(witness):
    """(leaf version, script bytes) of a script path spend, or None."""
    w = list(witness or [])
    if len(w) >= 2 and w[-1].startswith('50'):   # annex
        w.pop()
    if len(w) < 2 or not w[-1]:
        return None
    return int(w[-1][:2], 16) & 0xfe, bytes.fromhex(w[-2])


def leaf_kind(witness):
    sp = script_path(witness)
    if sp is None:
        return 'unknown'
    return {0xc0: 'hashcover', 0xc2: 'pqc', 0xc4: 'ecc'}.get(sp[0], f'0x{sp[0]:02x}')


def ops(script):
    """(opcode, size of its push) of each operation of a script, until the end or a truncated push."""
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
        yield op, size


def uses_checkshrincs(script):
    """Whether a script contains OP_CHECKSHRINCS* (skipping pushed data)."""
    return any(op in CHECKSHRINCS for op, _ in ops(script))


def uses_p521(script):
    """Whether a 66-byte push comes directly before OP_CHECKSIG*: a P-521 key (bip-p521-tapscript)."""
    prev = 0
    for op, size in ops(script):
        if op in CHECKSIG and prev == P521_KEY_SIZE:
            return True
        prev = size
    return False


def taproot_kind(witness):
    sp = script_path(witness)
    if sp and sp[0] == 0xc0:
        if uses_checkshrincs(sp[1]):
            return 'checkshrincs'
        if uses_p521(sp[1]):
            return 'p521'
    return None


def classify(tx):
    outs = [o for o in tx['vout'] if o['scriptPubKey'].get('type') == P2MR]
    spends = []
    for i in tx['vin']:
        kind = i.get('prevout', {}).get('scriptPubKey', {}).get('type')
        if kind == P2MR:
            spends.append(leaf_kind(i.get('txinwitness')))
        elif kind == TAPROOT and (k := taproot_kind(i.get('txinwitness'))):
            spends.append(k)
    if not outs and not spends:
        return None
    fee = tx.get('fee')
    return {
        'txid': tx['txid'],
        'outputs': len(outs),
        'value': sum(round(o['value'] * 1e8) for o in outs),
        'spends': spends,
        'vsize': tx['vsize'],
        'fee': round(fee * 1e8) if fee is not None else None,
    }


hashes = {}       # height -> block hash already scanned
confirmed = {}    # height -> [entry, ...] in block order
mempool = {}      # txid -> entry or None (not P2MR)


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

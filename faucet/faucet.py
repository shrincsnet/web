#!/usr/bin/env python3
"""P2MR signet faucet: a small, dependency-free web faucet for a custom signet.

Config comes from environment variables (see /etc/p2mr-faucet/faucet.env).
Anti-abuse: a hashcash-style proof of work solved in the browser, plus
per-IP and per-address cooldowns, a per-IP daily cap and a daily cap over all claims, kept in SQLite.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

E = os.environ
RPC_URL = E["RPC_URL"]
RPC_AUTH = base64.b64encode(f'{E["RPC_USER"]}:{E["RPC_PASSWORD"]}'.encode()).decode()
SECRET = bytes.fromhex(E["HMAC_SECRET"])
HOST = E.get("LISTEN_HOST", "0.0.0.0")
PORT = int(E.get("LISTEN_PORT", "8081"))
DB_PATH = E.get("DB_PATH", "/var/lib/p2mr-faucet/faucet.sqlite")
DEFAULT_SATS = int(E.get("DEFAULT_SATS", "10000000"))
MAX_SATS = int(E.get("MAX_SATS", "100000000"))
MIN_SATS = int(E.get("MIN_SATS", "10000"))
COOLDOWN = int(E.get("COOLDOWN_SECS", "900"))
DAILY_CAP = int(E.get("DAILY_CAP_SATS", "500000000"))
# Over all claimants: bounds what many addresses (a botnet, or visitors of a page that calls the
# MCP server) can take in a day, whatever the per-IP limits allow. 0 disables it.
GLOBAL_DAILY_CAP = int(E.get("GLOBAL_DAILY_CAP_SATS", "100000000000"))
POW_BITS = int(E.get("POW_BITS", "18"))
CHALLENGE_TTL = 600
TRUST_PROXY = E.get("TRUST_PROXY", "0") == "1"
SIGNET_CHALLENGE = E.get("SIGNET_CHALLENGE", "")
SEED_NODE = E.get("SEED_NODE", "")
INDEX_HTML = (Path(__file__).parent / "index.html").read_bytes()
_cred = Path(E.get("CREDENTIALS_DIRECTORY", "/nonexistent")) / "mcptoken"
MCP_TOKEN = _cred.read_bytes().strip() if _cred.is_file() else b""
if len(MCP_TOKEN) < 32:
    MCP_TOKEN = b""  # fail closed if missing or too short

send_lock = threading.Lock()
db_lock = threading.Lock()


class RPCError(Exception):
    pass


def rpc(method, *params):
    body = json.dumps({"jsonrpc": "1.0", "id": "faucet", "method": method, "params": list(params)}).encode()
    req = urllib.request.Request(RPC_URL, data=body, headers={
        "Authorization": "Basic " + RPC_AUTH, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            out = json.load(r)
    except urllib.error.HTTPError as e:
        try:
            out = json.load(e)
        except Exception:
            raise RPCError(f"node returned HTTP {e.code}")
    if out.get("error"):
        raise RPCError(out["error"].get("message", "RPC error"))
    return out["result"]


def db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("CREATE TABLE IF NOT EXISTS claims (ts INTEGER, ip TEXT, address TEXT, sats INTEGER, txid TEXT)")
    conn.execute("CREATE TABLE IF NOT EXISTS used_challenges (id TEXT PRIMARY KEY, ts INTEGER)")
    conn.execute("CREATE INDEX IF NOT EXISTS claims_ip ON claims (ip, ts)")
    conn.execute("CREATE INDEX IF NOT EXISTS claims_addr ON claims (address, ts)")
    return conn


# ---- proof of work -------------------------------------------------------

def make_challenge():
    cid = secrets.token_hex(16)
    ts = int(time.time())
    msg = f"{cid}.{ts}.{POW_BITS}"
    sig = hmac.new(SECRET, msg.encode(), hashlib.sha256).hexdigest()[:32]
    return f"{msg}.{sig}"


def leading_zero_bits(digest):
    n = 0
    for b in digest:
        if b == 0:
            n += 8
            continue
        return n + (8 - b.bit_length())
    return n


def check_pow(challenge, nonce):
    """Return the challenge id if valid, else raise ValueError."""
    try:
        cid, ts, bits, sig = challenge.split(".")
        ts, bits = int(ts), int(bits)
    except (ValueError, AttributeError):
        raise ValueError("malformed challenge")
    msg = f"{cid}.{ts}.{bits}"
    good = hmac.new(SECRET, msg.encode(), hashlib.sha256).hexdigest()[:32]
    if not hmac.compare_digest(good, sig):
        raise ValueError("invalid challenge")
    if bits < POW_BITS:
        raise ValueError("challenge too easy")
    if time.time() - ts > CHALLENGE_TTL:
        raise ValueError("challenge expired, try again")
    if not isinstance(nonce, str) or len(nonce) > 32:
        raise ValueError("bad nonce")
    digest = hashlib.sha256(f"{challenge}:{nonce}".encode()).digest()
    if leading_zero_bits(digest) < bits:
        raise ValueError("proof of work does not meet the target")
    return cid


# ---- claim logic ---------------------------------------------------------

def claim(ip, address, sats, challenge, nonce, trusted=False):
    if not isinstance(address, str) or not (10 <= len(address) <= 100):
        raise ValueError("enter a signet address")
    address = address.strip()
    try:
        sats = int(sats)
    except (TypeError, ValueError):
        raise ValueError("bad amount")
    if not MIN_SATS <= sats <= MAX_SATS:
        raise ValueError(f"amount must be between {MIN_SATS:,} and {MAX_SATS:,} sats")
    cid = None if trusted else check_pow(challenge, nonce)

    info = rpc("validateaddress", address)
    if not info.get("isvalid"):
        raise ValueError("not a valid address for this signet")

    now = int(time.time())
    with db_lock:
        conn = db()
        try:
            if cid is not None:
                if conn.execute("SELECT 1 FROM used_challenges WHERE id=?", (cid,)).fetchone():
                    raise ValueError("challenge already used, try again")
                conn.execute("INSERT INTO used_challenges VALUES (?,?)", (cid, now))
                conn.execute("DELETE FROM used_challenges WHERE ts<?", (now - 2 * CHALLENGE_TTL,))
                conn.commit()
            for col, val, what in (("ip", ip, "your IP"), ("address", address, "this address")):
                row = conn.execute(f"SELECT MAX(ts) FROM claims WHERE {col}=?", (val,)).fetchone()
                if row[0] and now - row[0] < COOLDOWN:
                    wait = COOLDOWN - (now - row[0])
                    raise ValueError(f"{what} claimed recently; try again in {(wait + 59) // 60} min")
            spent = conn.execute("SELECT COALESCE(SUM(sats),0) FROM claims WHERE ip=? AND ts>?",
                                 (ip, now - 86400)).fetchone()[0]
            if spent + sats > DAILY_CAP:
                raise ValueError(f"daily limit reached ({DAILY_CAP / 1e8:g} sBTC per 24h)")
            if GLOBAL_DAILY_CAP:
                total = conn.execute("SELECT COALESCE(SUM(sats),0) FROM claims WHERE ts>?",
                                     (now - 86400,)).fetchone()[0]
                if total + sats > GLOBAL_DAILY_CAP:
                    raise ValueError("the faucet has given out its limit for the last 24 hours; try again later")
            rowid = conn.execute("INSERT INTO claims VALUES (?,?,?,?,NULL)",
                                 (now, ip, address, sats)).lastrowid
            conn.commit()  # reservation: parallel claims see it before sendtoaddress
        finally:
            conn.close()

    try:
        with send_lock:
            txid = rpc("sendtoaddress", address, f"{sats / 1e8:.8f}", "faucet")
    except RPCError:
        # Node explicitly rejected the send: release the reservation.
        with db_lock:
            conn = db()
            conn.execute("DELETE FROM claims WHERE rowid=?", (rowid,))
            conn.commit()
            conn.close()
        raise
    except Exception as e:
        # Non-RPCError (e.g. timeout): keep the row because the tx may have been sent.
        print(f"claim rowid={rowid} ip={ip} left pending (txid=NULL) after {type(e).__name__}: {e}", flush=True)
        raise

    with db_lock:
        conn = db()
        conn.execute("UPDATE claims SET txid=? WHERE rowid=?", (txid, rowid))
        conn.commit()
        conn.close()
    return txid


_info_cache = {"t": 0, "v": None}


def info():
    if time.time() - _info_cache["t"] < 5 and _info_cache["v"]:
        return _info_cache["v"]
    chain = rpc("getblockchaininfo")
    bal = rpc("getbalances")["mine"]
    net = rpc("getnetworkinfo")
    with db_lock:
        conn = db()
        rows = conn.execute("SELECT ts, address, sats, txid FROM claims WHERE txid IS NOT NULL ORDER BY ts DESC LIMIT 12").fetchall()
        day = conn.execute("SELECT COUNT(*), COALESCE(SUM(sats),0) FROM claims WHERE ts>?",
                           (int(time.time()) - 86400,)).fetchone()
        conn.close()
    v = {
        "height": chain["blocks"],
        "tip_time": chain.get("time"),
        "balance_sats": round(float(bal["trusted"]) * 1e8),
        "pending_sats": round((float(bal["untrusted_pending"]) + float(bal["immature"])) * 1e8),
        "peers": net["connections"],
        "version": net["subversion"],
        "claims_24h": day[0],
        "sats_24h": day[1],
        "recent": [{"ts": t, "address": a[:10] + "…" + a[-6:], "sats": s, "txid": x} for t, a, s, x in rows],
        "limits": {"default_sats": DEFAULT_SATS, "max_sats": MAX_SATS, "min_sats": MIN_SATS,
                   "cooldown_secs": COOLDOWN, "daily_cap_sats": DAILY_CAP,
                   "global_daily_cap_sats": GLOBAL_DAILY_CAP},
        "network": {"signetchallenge": SIGNET_CHALLENGE, "seed_node": SEED_NODE,
                    "signetblocktime": 150, "p2mr_activation": "p2mr@1"},
    }
    _info_cache.update(t=time.time(), v=v)
    return v


# ---- HTTP ----------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    server_version = "p2mr-faucet/1.0"
    sys_version = ""

    def log_message(self, fmt, *args):
        print(f"{self.client_ip()} {fmt % args}", flush=True)

    def client_ip(self):
        if TRUST_PROXY:
            fwd = self.headers.get("X-Forwarded-For", "")
            if fwd:
                return fwd.split(",")[0].strip()
        return self.client_address[0]

    def send(self, code, body, ctype="application/json"):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        try:
            if path in ("/", "/index.html"):
                return self.send(200, INDEX_HTML, "text/html; charset=utf-8")
            if path == "/api/info":
                return self.send(200, info())
            if path == "/api/challenge":
                return self.send(200, {"challenge": make_challenge(), "bits": POW_BITS})
            if path == "/healthz":
                return self.send(200, {"ok": True, "height": rpc("getblockchaininfo")["blocks"]})
        except RPCError as e:
            return self.send(503, {"error": f"node unavailable: {e}"})
        self.send(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/api/claim":
            return self.send(404, {"error": "not found"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
            if n <= 0 or n > 4096:
                raise ValueError("bad request")
            req = json.loads(self.rfile.read(n))
            if not isinstance(req, dict):
                raise ValueError("bad request")
            tok = self.headers.get("X-Faucet-Token", "").encode()
            trusted = bool(MCP_TOKEN) and hmac.compare_digest(tok, MCP_TOKEN)
            txid = claim(self.client_ip(), req.get("address"), req.get("sats", DEFAULT_SATS),
                         req.get("challenge", ""), req.get("nonce", ""), trusted)
            self.send(200, {"txid": txid})
        except ValueError as e:
            self.send(400, {"error": str(e)})
        except RPCError as e:
            self.send(502, {"error": f"node error: {e}"})
        except Exception:
            self.send(500, {"error": "internal error"})


if __name__ == "__main__":
    db().close()
    ThreadingHTTPServer.request_queue_size = 128
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    srv.daemon_threads = True
    print(f"faucet listening on {HOST}:{PORT}", flush=True)
    srv.serve_forever()

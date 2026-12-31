# SHRINCSnet: web services

Source for the services behind [shrincsnet.com](https://shrincsnet.com), a custom Bitcoin
signet running [Hashstone](https://hashstone.org/): Pay-to-Merkle-Root outputs (BIP 360, witness
v2) and tapscript leaf version 0xc2 ([bip-tapscript-c2](https://github.com/bitcoin-hashstone/bips/pull/4)),
whose signature opcodes take secp256k1, SHRINCS and P-521 Schnorr keys. The node is
[bitcoin-hashstone/bitcoin#7](https://github.com/bitcoin-hashstone/bitcoin/pull/7) plus
`-signetblocktime` ([shrincsnet/bitcoin-dev#130](https://github.com/shrincsnet/bitcoin-dev/pull/130))
and, from block 4800, [Waystone](https://delvingbitcoin.org/t/waystone-updates/4108) outputs in witness v3.

> Test coins only. The consensus code and the SHRINCS / P-521 code have not been reviewed.

> The web wallet (`wallet/`) and the MCP wallet tools were built for the network's previous rules
> (P2MR leaves with typed keys) and are disabled until they support Hashstone: nginx
> redirects wallet.shrincsnet.com to the homepage, and the MCP `wallet_*` tools return an error.

![Homepage](docs/screenshots/homepage.png)

## Services

| Service | URL | Source |
|---|---|---|
| Homepage | https://shrincsnet.com | [`site/`](site) |
| Web wallet (disabled) | https://wallet.shrincsnet.com | [`wallet/`](wallet) |
| Faucet | https://faucet.shrincsnet.com | [`faucet/`](faucet) |
| MCP server for agents | https://mcp.shrincsnet.com | [`mcp/`](mcp) |
| Explorer + REST API | https://mempool.shrincsnet.com | [shrincsnet/mempool](https://github.com/shrincsnet/mempool/tree/hashstone-rules) |
| Electrum | `ssl://electrs.shrincsnet.com:50002` | [mempool/electrs](https://github.com/mempool/electrs) (full index; `deploy/systemd/mempool-electrs.service`) |
| Electrum over WebSocket | `wss://shrincsnet.com/electrum-websocket` | same mempool/electrs, bridged by [websocat](https://github.com/vi/websocat) 1.14.2 (`deploy/systemd/electrs-ws.service`) |
| Seed node (P2P) | `shrincsnet.com:38333` | [shrincsnet/bitcoin-dev](https://github.com/shrincsnet/bitcoin-dev/tree/waystone-hashstone), branch `waystone-hashstone` |

The web wallet is built on [shrincsnet/bdk-dev](https://github.com/shrincsnet/bdk-dev/tree/feat/p2mr)
and [shrincsnet/rust-miniscript-dev](https://github.com/shrincsnet/rust-miniscript-dev/tree/p2mr), which implement the previous rules.
All repositories: https://github.com/orgs/shrincsnet/repositories

<table>
  <tr>
    <td><img src="docs/screenshots/wallet.png" alt="Web wallet"></td>
    <td><img src="docs/screenshots/faucet.png" alt="Faucet"></td>
  </tr>
  <tr>
    <td align="center">Web wallet</td>
    <td align="center">Faucet</td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/explorer.png" alt="Explorer"></td>
    <td align="center"><img src="docs/screenshots/homepage-mobile.png" alt="Homepage on mobile" width="220"></td>
  </tr>
  <tr>
    <td align="center">Explorer</td>
    <td align="center">Homepage on mobile</td>
  </tr>
</table>

## Layout

```
site/      static homepage, llms.txt / llms-full.txt for agents
wallet/    browser wallet (previous rules, disabled): core/ (Rust -> WASM) and web/ (static UI)
mcp/       MCP server (Node) exposing chain, node and faucet tools (wallet tools disabled)
faucet/    dependency-free Python faucet with hashcash proof of work and rate limits
feed/      polls bitcoind and writes the "recent Hashstone transactions" JSON for the homepage
signer/    cron-driven block signer/miner (one block per ~150 s)
release/   builds portable bitcoind release archives and publishes them to /downloads
deploy/    nginx, systemd units, sanitized node config, faucet env template
```

## Network parameters

```ini
signet=1
[signet]
signetchallenge=512103ccf12d97810579693a7dc0b44666bd89cb6b04a7f08a01cf10bceb2388d94c9a51ae
signetblocktime=150
testactivationheight=hashstone@1
testactivationheight=waystone@4800
addnode=shrincsnet.com:38333
```

Network magic `792cf696` (mempool/electrs takes it byte-reversed: `--magic 96f62c79`). The node
keeps this chain in `<datadir>/signet_792cf696`.

## Building

**Wallet core (WASM).** Used by `wallet/web` (disabled; the MCP server no longer loads it). Output goes to `pkg/`, which is not committed.

```sh
cd wallet/core
cargo build --release --target wasm32-unknown-unknown
wasm-bindgen --target web --out-dir ../web/pkg \
  --out-name wallet_core target/wasm32-unknown-unknown/release/shrincsnet_wallet_core.wasm
```

**MCP server.**

```sh
cd mcp && npm ci
LLMS_FULL=../site/llms-full.txt RPC_PASS=... node server.mjs   # listens on 127.0.0.1:8090
```

**Faucet.** Copy `deploy/config/faucet.env.example` to `/etc/p2mr-faucet/faucet.env`, fill in
`RPC_PASSWORD` and `HMAC_SECRET` (`openssl rand -hex 32`), then start `p2mr-faucet.service`.

**Release binaries.** `release/build.sh` builds `bitcoind` and friends for x86_64/aarch64 Linux and
Win64 with Bitcoin Core's depends system. `release/publish.py` copies them into the web root and
rewrites the Downloads section of the homepage.

## Deployment

Everything runs on one small Ubuntu host behind nginx with a wildcard Let's Encrypt certificate:

| Path in repo | Installed to |
|---|---|
| `site/` | `/var/www/shrincsnet` |
| `wallet/web/` + `pkg/` | `/var/www/shrincsnet-wallet` (nginx redirects its page to the homepage while disabled) |
| `mcp/` + `site/llms-full.txt` | `/opt/shrincsnet-mcp` (the server reads `llms-full.txt` beside `server.mjs`, or `$LLMS_FULL`) |
| `faucet/` | `/opt/p2mr-faucet` |
| `feed/` | `/opt/p2mr-feed` |
| `signer/p2mr-signet-sign` | `/usr/local/bin` (cron: `/etc/cron.d/p2mr-signet-signer`) |
| `deploy/nginx/shrincsnet.conf` | `/etc/nginx/sites-available/mempool` (the one enabled site) |
| `deploy/nginx/shrincsnet-tls.conf` | `/etc/nginx/snippets` |
| `deploy/nginx/streams-shrincsnet.conf` | `/etc/nginx/streams-shrincsnet.conf` (Electrum TLS on :50002, included from `nginx.conf`) |
| `deploy/systemd/` | `/etc/systemd/system` |
| `deploy/bin/bcli` | `/usr/local/bin` |
| `deploy/bin/electrs-watchdog` | `/usr/local/sbin` (run each minute by `electrs-watchdog.timer`) |
| `deploy/config/nftables-shrincs.conf` | `/etc/nftables-shrincs.conf` (loaded by `shrincs-nftables.service`) |

The WebSocket bridge needs `websocat` at `/usr/local/bin/websocat`: the
`websocat.aarch64-unknown-linux-musl` asset of [v1.14.2](https://github.com/vi/websocat/releases/tag/v1.14.2),
sha256 `cdd6b0bee24c81c537cb9ef257b433625355e0bbe002235f8df1e70acbd2c1dd`.

The Node services (`mempool-backend.service` and `shrincsnet-mcp.service`) use `/usr/local/bin/node`.
Keep it on Node.js `>=26.15.1` (or `22.x`/`24.x` LTS); `26.0.0`–`26.15.0` are affected by
CVE-2026-143945 (`JSON.parse()` memory corruption in V8 14.6).

The Electrum and Esplora server is [mempool/electrs](https://github.com/mempool/electrs), cross-compiled
for aarch64 (`cargo build --release --target aarch64-unknown-linux-gnu` in a `rust:1.88-bookworm` container with
`g++-aarch64-linux-gnu`) and installed as `/usr/local/bin/mempool-electrs`. It listens on 127.0.0.1 only:
Electrum 50011 (behind the TLS stream on :50002 and the WebSocket bridge), Esplora REST 3003, metrics 54224.
The mempool backend uses it in Electrum mode (`ELECTRUM.PORT` 50011). Esplora mode would drop the backend's
own address, tx and block routes, which MCP and the wallet use. It replaced romanz electrs 0.12.1 on
2026-12-11. That server refetched whole blocks for every address lookup and served one request at a time.

`electrs-watchdog` restarts mempool-electrs when it stops making progress (no Electrum reply and no
completed request for 5 minutes) or falls more than 5 blocks behind the node.

## Secrets

No credentials are in this repository. The services read them at runtime:

- **bitcoind RPC**: `rpcauth=` lines are removed from `deploy/config/bitcoin.conf`. Generate your
  own with `share/rpcauth/rpcauth.py` from the bitcoin source tree.
- **mempool-electrs**: bitcoind RPC `user:password` in `/etc/mempool-electrs/signet/.cookie`
  (`root:mempool-electrs`, 0640), read at runtime instead of passed on the command line.
- **MCP server and feed**: RPC password via systemd `LoadCredential=rpcpass:...`.
- **Faucet**: `RPC_PASSWORD` and `HMAC_SECRET` from `/etc/p2mr-faucet/faucet.env` (template only here).
- **Block signer**: the signing key lives in bitcoind's `signer` wallet and never leaves the node.
- **mempool backend config** is not included; see the mempool repo's `mempool-config.sample.json`.

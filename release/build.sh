#!/usr/bin/env bash
# Portable release binaries of the SHRINCSnet (Hashstone) node, built with Bitcoin Core's depends system.
# Usage: build.sh [HOST ...]   (default: x86_64-linux-gnu aarch64-linux-gnu x86_64-w64-mingw32)
set -uo pipefail

SRC=$HOME/bitcoin
WORK=$HOME/release-build
OUT=$WORK/out
LOGS=$WORK/logs
COMMIT=$(git -C "$SRC" rev-parse --short=7 HEAD)
NAME=shrincsnet-bitcoin-$COMMIT
HOSTS=("${@:-x86_64-linux-gnu aarch64-linux-gnu x86_64-w64-mingw32}")
HOSTS=(${HOSTS[*]})
mkdir -p "$OUT" "$LOGS"

readme() {  # $1 = dir
  cat > "$1/README.txt" <<EOF
SHRINCSnet - Bitcoin Post-Quantum Signet Test Network
Built from https://github.com/shrincsnet/bitcoin-dev branch waystone-hashstone, commit $COMMIT:
the Hashstone reference implementation (bitcoin-hashstone/bitcoin#7) plus -signetblocktime
and Waystone in witness v3 (active from block 4800).
Prototype consensus code that nobody has reviewed. Test coins only.

Start: bitcoind -conf=<path to the bitcoin.conf in this archive>
Network details: https://shrincsnet.com
EOF
  cat > "$1/bitcoin.conf" <<'EOF'
signet=1
txindex=1

[signet]
signetchallenge=512103ccf12d97810579693a7dc0b44666bd89cb6b04a7f08a01cf10bceb2388d94c9a51ae
signetblocktime=150
testactivationheight=hashstone@1
testactivationheight=waystone@4800
addnode=shrincsnet.com:38333
EOF
}

for HOST in "${HOSTS[@]}"; do
  LOG=$LOGS/$HOST.log
  echo "=== $HOST: $(date -u +%FT%TZ)" | tee -a "$LOGS/summary.log"
  (
    set -e
    make -C "$SRC/depends" HOST="$HOST" NO_QT=1 NO_QR=1 NO_ZMQ=1 NO_USDT=1 NO_IPC=1 -j1
    B=$WORK/build-$HOST
    cmake -S "$SRC" -B "$B" --toolchain "$SRC/depends/$HOST/toolchain.cmake" \
      -DBUILD_TESTS=OFF -DBUILD_BENCH=OFF -DBUILD_FUZZ_BINARY=OFF -DBUILD_GUI=OFF \
      -DBUILD_KERNEL_LIB=OFF -DWITH_ZMQ=OFF -DENABLE_IPC=OFF -DCMAKE_BUILD_TYPE=Release \
      -DBUILD_TX=ON -DBUILD_UTIL=ON -DBUILD_WALLET_TOOL=ON \
      -DAPPEND_LDFLAGS="$([[ $HOST == *linux* ]] && echo -static-libstdc++ -static-libgcc)"
    cmake --build "$B" -j1
    STAGE=$WORK/stage/$NAME-$HOST
    rm -rf "$STAGE"; mkdir -p "$STAGE"
    cmake --install "$B" --prefix "$STAGE" --strip
    rm -rf "$STAGE/share" "$STAGE/include" "$STAGE/lib"
    readme "$STAGE"
    cd "$WORK/stage"
    if [[ $HOST == *mingw32 ]]; then
      rm -f "$OUT/$NAME-win64.zip"; zip -qr "$OUT/$NAME-win64.zip" "$NAME-$HOST"
    else
      tar -czf "$OUT/$NAME-$HOST.tar.gz" "$NAME-$HOST"
    fi
  ) >"$LOG" 2>&1 && echo "    ok" | tee -a "$LOGS/summary.log" || echo "    FAILED (see $LOG)" | tee -a "$LOGS/summary.log"
done

cd "$OUT" && sha256sum shrincsnet-bitcoin-* > SHA256SUMS
echo "=== done: $(date -u +%FT%TZ)" | tee -a "$LOGS/summary.log"

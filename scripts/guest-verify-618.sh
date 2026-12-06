#!/bin/sh
set -eu

MODE="${1:-all}"
MODROOT="${2:?missing modroot}"
OUT="/work/results/linux-6.18.60"
mkdir -p "$OUT"

echo "================================================================"
echo "KERNEL: $(uname -a)"
echo "CPU:    $(grep -m1 'model name' /proc/cpuinfo || echo unknown)"
echo "MEM:    $(grep -m1 'MemTotal' /proc/meminfo || echo unknown)"
echo "================================================================"

# Basic networking + /etc files required by nfs-utils / libtirpc
hostname localhost
ip link set lo up
ip addr add 127.0.0.1/8 dev lo 2>/dev/null || true

cat > /etc/hosts <<'EOF'
127.0.0.1 localhost
::1 localhost
EOF
cat > /etc/passwd <<'EOF'
root:x:0:0:root:/root:/bin/sh
nobody:x:65534:65534:nobody:/nonexistent:/bin/false
EOF
cat > /etc/group <<'EOF'
root:x:0:
nogroup:x:65534:
EOF
cat > /etc/protocols <<'EOF'
ip 0 IP
icmp 1 ICMP
tcp 6 TCP
udp 17 UDP
EOF
cat > /etc/services <<'EOF'
sunrpc 111/tcp
sunrpc 111/udp
nfs 2049/tcp
nfs 2049/udp
EOF
cat > /etc/netconfig <<'EOF'
udp        tpi_clts      v     inet     udp     -       -
tcp        tpi_cots_ord  v     inet     tcp     -       -
udp6       tpi_clts      v     inet6    udp     -       -
tcp6       tpi_cots_ord  v     inet6    tcp     -       -
rawip      tpi_raw       -     inet      -      -       -
local      tpi_cots_ord  -     loopback  -      -       -
EOF

load_mod() {
    rel="$1"
    shift || true
    src="$MODROOT/$rel"
    if [ ! -f "$src" ]; then
        echo "WARN: missing $src"
        return 0
    fi
    ko="/tmp/$(basename "$rel" .xz)"
    xzcat "$src" > "$ko"
    insmod "$ko" "$@" || true
    rm -f "$ko"
}

# Load x86-64 crypto + kTLS + SUNRPC + NFSv4 + NFSD modules.
# CRITICAL: localio_enabled=0 forces ALL NFSv4 loopback READ/WRITE RPCs
# through real TCP + kernel kTLS instead of LOCALIO bypass!
load_mod kernel/arch/x86/crypto/aesni-intel.ko.xz
load_mod kernel/arch/x86/crypto/ghash-clmulni-intel.ko.xz
load_mod kernel/crypto/gcm.ko.xz
load_mod kernel/crypto/ccm.ko.xz
load_mod kernel/lib/crypto/libchacha.ko.xz
load_mod kernel/crypto/chacha.ko.xz
load_mod kernel/lib/crypto/libpoly1305.ko.xz
load_mod kernel/crypto/chacha20poly1305.ko.xz
load_mod kernel/net/tls/tls.ko.xz
load_mod kernel/net/sunrpc/sunrpc.ko.xz
load_mod kernel/fs/nfs_common/grace.ko.xz
load_mod kernel/fs/nfs_common/nfs_localio.ko.xz
load_mod kernel/fs/lockd/lockd.ko.xz
load_mod kernel/fs/nfs_common/nfs_acl.ko.xz
load_mod kernel/net/sunrpc/auth_gss/auth_rpcgss.ko.xz
load_mod kernel/net/dns_resolver/dns_resolver.ko.xz
load_mod kernel/fs/nfs/nfs.ko.xz localio_enabled=0
load_mod kernel/fs/nfs/nfsv4.ko.xz
load_mod kernel/fs/nfsd/nfsd.ko.xz

echo "nfs.localio_enabled=$(cat /sys/module/nfs/parameters/localio_enabled)"

# Generate fresh ECDSA P-256 test PKI (CA + server + valid client + rogue client)
PKI="/tmp/pki"
mkdir -p "$PKI"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$PKI/ca.key" -out "$PKI/ca.crt" -days 1 -subj "/CN=Kettles618CA" 2>/dev/null

openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$PKI/server.key" -out "$PKI/server.csr" -subj "/CN=localhost" 2>/dev/null
printf "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n" > "$PKI/srv.ext"
openssl x509 -req -in "$PKI/server.csr" -CA "$PKI/ca.crt" -CAkey "$PKI/ca.key" \
    -CAcreateserial -out "$PKI/server.crt" -days 1 -extfile "$PKI/srv.ext" 2>/dev/null

openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$PKI/client.key" -out "$PKI/client.csr" -subj "/CN=nfs-client-618" 2>/dev/null
printf "subjectAltName=DNS:nfs-client-618\nextendedKeyUsage=clientAuth\n" > "$PKI/cli.ext"
openssl x509 -req -in "$PKI/client.csr" -CA "$PKI/ca.crt" -CAkey "$PKI/ca.key" \
    -CAcreateserial -out "$PKI/client.crt" -days 1 -extfile "$PKI/cli.ext" 2>/dev/null

openssl x509 -in "$PKI/client.crt" -outform DER -out "$PKI/client.der"
openssl pkey -in "$PKI/client.key" -outform DER -out "$PKI/client_key.der"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$PKI/rogue.key" -out "$PKI/rogue.crt" -days 1 -subj "/CN=rogue-client" 2>/dev/null

# ==============================================================================
# PART 1: REAL LINUX 6.18.60 NFSv4.2-OVER-kTLS END-TO-END VERIFICATION
# ==============================================================================
run_verify() {
    echo "=== [1] Linux 6.18.60 io_uring + handshake genl --probe ==="
    /work/build/gcc-s2n-release/kettles --probe | tee "$OUT/probe.json"

    echo "=== [2] Starting Linux 6.18.60 NFSD v4.2 server ==="
    mkdir -p /export/tls /export/mtls /mnt/tls /mnt/mtls /mnt/reject /mnt/keyring \
             /var/lib/nfs/rpc_pipefs /var/lib/nfs/v4recovery
    chmod 777 /export/tls /export/mtls
    mount -t rpc_pipefs sunrpc /var/lib/nfs/rpc_pipefs
    mount -t nfsd nfsd /proc/fs/nfsd

    cat > /etc/exports <<'EOF'
/export/tls  127.0.0.1(rw,async,no_subtree_check,no_root_squash,fsid=1,sec=sys,xprtsec=tls:mtls)
/export/mtls 127.0.0.1(rw,async,no_subtree_check,no_root_squash,fsid=2,sec=sys,xprtsec=mtls)
EOF
    : > /var/lib/nfs/etab
    : > /var/lib/nfs/rmtab
    exportfs -ra
    rpc.mountd -N 3 -u -n -t 2 &
    MOUNTD_PID=$!
    usleep 200000
    rpc.nfsd -N 3 -V 4.2 -U -t 4
    echo Y > /proc/fs/nfsd/v4_end_grace
    echo "NFSD active threads: $(cat /proc/fs/nfsd/threads) (grace ended)"

    start_kettles() {
        bin="$1"
        shift
        "$bin" \
            --client-truststore="$PKI/ca.crt" \
            --server-truststore="$PKI/ca.crt" \
            --server-cert="$PKI/server.crt" \
            --server-key="$PKI/server.key" \
            "$@" \
            -v -v > /tmp/kettles.log 2>&1 &
        KETTLES_PID=$!
        # Wait until daemon prints listening line (or exits)
        w=0
        while [ "$w" -lt 40 ]; do
            if grep -q "ready: backend=" /tmp/kettles.log 2>/dev/null; then
                break
            fi
            if ! kill -0 "$KETTLES_PID" 2>/dev/null; then
                echo "FAIL: kettles exited early!"
                cat /tmp/kettles.log
                exit 1
            fi
            usleep 50000
            w=$((w + 1))
        done
    }

    stop_kettles() {
        if [ -n "${KETTLES_PID:-}" ]; then
            kill -TERM "$KETTLES_PID" 2>/dev/null || true
            wait "$KETTLES_PID" 2>/dev/null || true
            KETTLES_PID=""
        fi
    }

    # Generate 16 MiB test payload
    dd if=/dev/urandom of=/tmp/payload16m.bin bs=1M count=16 2>/dev/null
    EXP_SHA="$(sha256sum /tmp/payload16m.bin | awk '{print $1}')"

    echo "=== [3] End-to-End NFSv4.2 xprtsec=tls & xprtsec=mtls across ALL 5 TLS backends ==="
    for b in s2n openssl gnutls mbedtls awslc; do
        BIN="/work/build/gcc-${b}-release/kettles"
        echo "--- Testing real NFSv4.2 kTLS with backend=$b ---"
        start_kettles "$BIN" --client-cert="$PKI/client.crt" --client-key="$PKI/client.key"

        BEFORE_TX="$(awk '/TlsTxSw/{print $2}' /proc/net/tls_stat)"
        if ! mount.nfs4 -o vers=4.2,xprtsec=tls,retry=0,timeo=50,retrans=1 127.0.0.1:/export/tls /mnt/tls; then
            echo "FAIL: mount xprtsec=tls failed for backend=$b"
            echo "--- kettles.log ---"
            cat /tmp/kettles.log
            echo "--- dmesg tail ---"
            dmesg | tail -n 20
            exit 1
        fi
        AFTER_TX="$(awk '/TlsTxSw/{print $2}' /proc/net/tls_stat)"
        if [ "$AFTER_TX" -le "$BEFORE_TX" ]; then
            echo "FAIL: TlsTxSw did not increment on xprtsec=tls ($BEFORE_TX -> $AFTER_TX)"
            cat /tmp/kettles.log
            exit 1
        fi
        cp /tmp/payload16m.bin "/mnt/tls/test_${b}.bin"
        sync
        echo 3 > /proc/sys/vm/drop_caches
        GOT_SHA="$(sha256sum "/mnt/tls/test_${b}.bin" | awk '{print $1}')"
        if [ "$GOT_SHA" != "$EXP_SHA" ]; then
            echo "FAIL: SHA-256 mismatch on xprtsec=tls ($b)"
            exit 1
        fi
        rm -f "/mnt/tls/test_${b}.bin"
        umount /mnt/tls

        # Adversarial: xprtsec=tls against mtls-only export MUST fail (proves XPT_PEER_AUTH=0)!
        if mount.nfs4 -o vers=4.2,xprtsec=tls,retry=0,timeo=50,retrans=1 127.0.0.1:/export/mtls /mnt/reject 2>/dev/null; then
            echo "FAIL: xprtsec=tls unexpectedly mounted xprtsec=mtls-only export ($b)!"
            umount /mnt/reject || true
            exit 1
        fi

        # Valid xprtsec=mtls mount MUST succeed (proves HANDSHAKE_A_DONE_REMOTE_AUTH -> XPT_PEER_AUTH=1)!
        if ! mount.nfs4 -o vers=4.2,xprtsec=mtls,retry=0,timeo=50,retrans=1 127.0.0.1:/export/mtls /mnt/mtls; then
            echo "FAIL: mount xprtsec=mtls failed for backend=$b"
            cat /tmp/kettles.log
            exit 1
        fi
        cp /tmp/payload16m.bin "/mnt/mtls/test_${b}.bin"
        sync
        echo 3 > /proc/sys/vm/drop_caches
        GOT_SHA="$(sha256sum "/mnt/mtls/test_${b}.bin" | awk '{print $1}')"
        if [ "$GOT_SHA" != "$EXP_SHA" ]; then
            echo "FAIL: SHA-256 mismatch on xprtsec=mtls ($b)"
            exit 1
        fi
        rm -f "/mnt/mtls/test_${b}.bin"
        umount /mnt/mtls

        stop_kettles
        echo "PASS backend=$b: xprtsec=tls + mtls-isolation + xprtsec=mtls + 16 MiB SHA-256 verified"
        grep "shutdown:" /tmp/kettles.log || true
    done

    echo "=== [4] Kernel Keyring Override (cert_serial + privkey_serial DER->PEM) ==="
    CERT_SER="$(keyctl padd user nfs_cli_cert @u < "$PKI/client.der")"
    KEY_SER="$(keyctl padd user nfs_cli_key @u < "$PKI/client_key.der")"
    keyctl setperm "$CERT_SER" 0x3f3f3f3f
    keyctl setperm "$KEY_SER" 0x3f3f3f3f
    echo "Loaded DER keyring serials: cert=$CERT_SER key=$KEY_SER"

    # Start kettles WITHOUT default client cert/key so ONLY keyring override can authenticate!
    start_kettles /work/build/gcc-s2n-release/kettles
    mount.nfs4 -o "vers=4.2,xprtsec=mtls,cert_serial=${CERT_SER},privkey_serial=${KEY_SER}" \
        127.0.0.1:/export/mtls /mnt/keyring
    echo "keyring-mtls-ok" > /mnt/keyring/check.txt
    sync
    echo 3 > /proc/sys/vm/drop_caches
    [ "$(cat /mnt/keyring/check.txt)" = "keyring-mtls-ok" ]
    rm -f /mnt/keyring/check.txt
    umount /mnt/keyring
    stop_kettles
    echo "PASS: Kernel keyring DER cert_serial/privkey_serial mTLS verified!"

    echo "=== [5] Adversarial Rogue Client Cert Rejection on xprtsec=mtls ==="
    start_kettles /work/build/gcc-s2n-release/kettles \
        --client-cert="$PKI/rogue.crt" --client-key="$PKI/rogue.key"
    if mount.nfs4 -o vers=4.2,xprtsec=mtls,retry=0,timeo=10,retrans=1 127.0.0.1:/export/mtls /mnt/reject 2>/dev/null; then
        echo "FAIL: rogue client cert was accepted on xprtsec=mtls!"
        umount /mnt/reject || true
        exit 1
    fi
    stop_kettles
    grep "shutdown:" /tmp/kettles.log || true
    echo "PASS: Rogue client cert rejected by kettles + NFSD!"

    DATE_BIN="date"
    case "$(date +%s%3N 2>/dev/null || true)" in
        *[!0-9]*|"")
            for cand in /nix/store/*-coreutils-*/bin/date; do
                if [ -x "$cand" ]; then
                    DATE_BIN="$cand"
                    break
                fi
            done
            ;;
    esac
    now_ms() { "$DATE_BIN" +%s%3N; }

    echo "=== [6] Bulk 256 MiB NFSv4.2 kTLS Data-Path Throughput (EXPECT_NO_PAD=1 vs 0, warmed & interleaved) ==="
    dd if=/dev/zero of=/tmp/zero256m.bin bs=1M count=256 2>/dev/null
    # Warm guest tmpfs / KVM EPT pages before timing
    cp /tmp/zero256m.bin /export/tls/warm.bin && rm -f /export/tls/warm.bin
    : > "$OUT/nfsv4_datapath.txt"
    for rep in 1 2 3; do
        for mode_pad in nopad_on nopad_off; do
            EXTRA=""
            [ "$mode_pad" = "nopad_off" ] && EXTRA="--no-expect-no-pad"
            start_kettles /work/build/gcc-s2n-release/kettles \
                --client-cert="$PKI/client.crt" --client-key="$PKI/client.key" $EXTRA
            mount.nfs4 -o vers=4.2,xprtsec=tls,rsize=1048576,wsize=1048576 127.0.0.1:/export/tls /mnt/tls
            TX0="$(awk '/TlsTxSw/{print $2}' /proc/net/tls_stat)"
            T0="$(now_ms)"
            dd if=/tmp/zero256m.bin of=/mnt/tls/bulk.bin bs=1M count=256 conv=fsync 2>/dev/null
            T1="$(now_ms)"
            echo 3 > /proc/sys/vm/drop_caches
            T2="$(now_ms)"
            dd if=/mnt/tls/bulk.bin of=/dev/null bs=1M count=256 2>/dev/null
            T3="$(now_ms)"
            TX1="$(awk '/TlsTxSw/{print $2}' /proc/net/tls_stat)"
            W_MS=$((T1 - T0))
            R_MS=$((T3 - T2))
            echo "NFSv4.2 kTLS 256 MiB ($mode_pad rep=$rep): write=${W_MS}ms read=${R_MS}ms delta_tls_socks=$((TX1 - TX0))" | tee -a "$OUT/nfsv4_datapath.txt"
            rm -f /mnt/tls/bulk.bin
            umount /mnt/tls
            stop_kettles
        done
    done
    echo "--- /proc/net/tls_stat after NFSv4.2 kTLS tests ---"
    cat /proc/net/tls_stat | tee "$OUT/tls_stat.txt"

    echo "=== [7] Real NFSv4.2 Mount/Umount Handshake Cycles (20x xprtsec=tls, 20x xprtsec=mtls) ==="
    start_kettles /work/build/gcc-s2n-release/kettles \
        --client-cert="$PKI/client.crt" --client-key="$PKI/client.key"
    : > "$OUT/nfsv4_mount_cycles.txt"
    for sec in tls mtls; do
        T0="$(now_ms)"
        i=0
        while [ "$i" -lt 20 ]; do
            mount.nfs4 -o "vers=4.2,xprtsec=${sec}" "127.0.0.1:/export/${sec}" "/mnt/${sec}"
            umount "/mnt/${sec}"
            i=$((i + 1))
        done
        T1="$(now_ms)"
        echo "Real NFSv4.2 20x mount+umount (xprtsec=${sec}): total=$((T1 - T0))ms" | tee -a "$OUT/nfsv4_mount_cycles.txt"
    done
    stop_kettles
    grep "shutdown:" /tmp/kettles.log | tee "$OUT/daemon_stats.txt"

    rpc.nfsd 0
    kill "$MOUNTD_PID" 2>/dev/null || true
    echo "=== ALL LINUX 6.18.60 NFSv4.2-OVER-kTLS VERIFICATION TESTS PASSED ==="
}

# ==============================================================================
# PART 2: CONTROLLED COMPARATIVE BENCHMARKS INSIDE LINUX 6.18.60 KVM
# ==============================================================================
run_bench() {
    echo "=== [B1] Binary Footprints & Shared Library Dependencies ==="
    : > "$OUT/footprints.txt"
    for b in s2n openssl gnutls mbedtls awslc; do
        BIN="/work/build/gcc-${b}-release/kettles"
        SZ="$(stat -c%s "$BIN")"
        LIBS="$(ldd "$BIN" | wc -l)"
        echo "backend=$b bin_bytes=$SZ shared_libs=$LIBS" | tee -a "$OUT/footprints.txt"
    done

    echo "=== [B2] Shootout 1: All 5 TLS Backends under Raw Linux 6.18 io_uring (3 reps x 256 iters) ==="
    : > "$OUT/backends.jsonl"
    for b in s2n openssl gnutls mbedtls awslc; do
        BIN="/work/build/gcc-${b}-release/kettles"
        # Warmup
        "$BIN" --bench --engine=uring --auth=tls --iters=32 --concurrency=1 \
            --client-truststore="$PKI/ca.crt" --server-truststore="$PKI/ca.crt" \
            --server-cert="$PKI/server.crt" --server-key="$PKI/server.key" \
            --client-cert="$PKI/client.crt" --client-key="$PKI/client.key" >/dev/null

        AUTHS="tls mtls psk"
        [ "$b" = "awslc" ] && AUTHS="tls mtls"
        for auth in $AUTHS; do
            for conc in 1 16; do
                for rep in 1 2 3; do
                    "$BIN" --bench --engine=uring --auth="$auth" --iters=256 --concurrency="$conc" \
                        --client-truststore="$PKI/ca.crt" --server-truststore="$PKI/ca.crt" \
                        --server-cert="$PKI/server.crt" --server-key="$PKI/server.key" \
                        --client-cert="$PKI/client.crt" --client-key="$PKI/client.key" \
                        | tee -a "$OUT/backends.jsonl"
                done
            done
        done
    done

    echo "=== [B3] Shootout 2: Raw Linux 6.18 io_uring vs Matched epoll+POSIX (3 reps x 256 iters) ==="
    : > "$OUT/reactors.jsonl"
    for b in s2n awslc openssl; do
        BIN="/work/build/gcc-${b}-release/kettles"
        AUTHS="tls mtls psk"
        [ "$b" = "awslc" ] && AUTHS="tls mtls"
        for auth in $AUTHS; do
            for conc in 1 16 64; do
                for eng in uring epoll; do
                    for rep in 1 2 3; do
                        "$BIN" --bench --engine="$eng" --auth="$auth" --iters=256 --concurrency="$conc" \
                            --client-truststore="$PKI/ca.crt" --server-truststore="$PKI/ca.crt" \
                            --server-cert="$PKI/server.crt" --server-key="$PKI/server.key" \
                            --client-cert="$PKI/client.crt" --client-key="$PKI/client.key" \
                            | tee -a "$OUT/reactors.jsonl"
                    done
                done
            done
        done
    done
    echo "=== ALL LINUX 6.18.60 BENCHMARKS COMPLETE ==="
}

case "$MODE" in
    verify) run_verify ;;
    bench)  run_bench ;;
    all)    run_verify; run_bench ;;
    *)      echo "Unknown mode: $MODE" >&2; exit 1 ;;
esac

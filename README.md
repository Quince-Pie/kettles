# kettles

`kettles` is a userspace TLS 1.3 handshake daemon for Linux 6.18+ NFSv4 over TLS (`xprtsec=tls`, `xprtsec=mtls`, and external PSK, RFC 9289). It is for Linux and NixOS administrators running encrypted NFSv4.2 mounts who want a single-process handshake agent with default post-quantum key exchange (`X25519MLKEM768`) and few runtime dependencies.

## Why it exists

The standard Linux handshake agent is `ktls-utils` (`tlshd`). It forks a child process per handshake, re-reads certificate and key files on each connection, links against `libnl` and `libkeyutils`, and relies on GnuTLS (which requires extra packages and priority overrides on current distributions to prefer `X25519MLKEM768`).

`kettles` replaces that model with a single persistent `io_uring` process. TLS contexts are loaded once at startup and swapped live on `SIGHUP` (retiring old contexts only after in-flight handshakes drain), and `io_uring`, Generic Netlink (`handshake`), and `keyctl` are called directly through C23 (`-std=c23`) UAPI definitions without `liburing`, `libnl`, or `libkeyutils`. You can build it against AWS-LC (`X25519MLKEM768` by default, fastest X.509/mTLS), s2n-tls (full RFC 9289 including external PSK), OpenSSL 3.5+ (`X25519MLKEM768` + external PSK), GnuTLS, or mbedTLS.

It is not a drop-in `tlshd` clone: it uses its own `[client]` / `[server]` / `[engine]` / `[debug]` INI format and requires Linux 6.18+ with C23 `glibc` (`>= 2.43`). In matched 2-VM Linux 6.18.60 NFSv4.2 `xprtsec=mtls` benchmarks (`X25519MLKEM768` + `no_pad_rx`), `kettles-awslc` uses 9.5×–10.8× less CPU per handshake than `ktls-utils` at `loglevel=1` (3.4×–4.4× less CPU at `loglevel=0` with logging disabled on both) at similar peak cgroup memory (~2.7–3.0 MiB) while staying at `pids.peak = 1`.

## Architecture

Kernel ABIs are defined directly from Linux 6.18 UAPI headers using C23 fixed-width enums and `static_assert` layout checks in [src/uapi_618.h](src/uapi_618.h):

- **Raw `io_uring` reactor ([src/uring.c](src/uring.c), [src/engine.c](src/engine.c))**:
  - Direct `io_uring_setup` / `io_uring_enter` / `io_uring_register` syscalls (`425 / 426 / 427`) with runtime opcode probing via blind `IORING_REGISTER_QUERY` (`fd = -1U`).
  - Ring setup: `SINGLE_ISSUER | DEFER_TASKRUN | TASKRUN_FLAG | NO_SQARRAY | SUBMIT_ALL | CQSIZE | NO_MMAP | REGISTERED_FD_ONLY | R_DISABLED`.
  - User-backed ring/SQE memory and `IORING_REGISTER_MEM_REGION` (`IORING_MEM_REGION_REG_WAIT_ARG`) with `IORING_ENTER_EXT_ARG | IORING_ENTER_EXT_ARG_REG | IORING_ENTER_NO_IOWAIT` (avoiding slot 63 due to the Linux 6.18 `array_index_nospec(..., cq_wait_size - size)` off-by-one bug in `io_uring/io_uring.c:3330`).
  - Incremental provided buffer ring (`IORING_REGISTER_PBUF_RING` + `IOU_PBUF_RING_INC`, `min_left = 4096`) for multishot `AF_NETLINK` `READY` / `ACCEPT` reception.
  - Linked flight submission (`SEND(MSG_WAITALL, IO_LINK | CQE_SKIP_SUCCESS) -> [RECV(MSG_TRUNC)] -> RECV(MSG_PEEK)`) and linked kTLS finalization (`[RECV(MSG_TRUNC)] -> [SEND(Finished)] -> URING_CMD(SETSOCKOPT TCP_ULP) -> TLS_TX -> TLS_RX -> TLS_RX_EXPECT_NO_PAD -> SEND(HANDSHAKE_CMD_DONE) -> CLOSE`), running `setsockopt` inline under `uring_lock` in `io_uring/cmd_net.c` without `io-wq` hops.
  - Exact TLS record framing (`RX_MODE_PEEK` -> `RX_MODE_EXACT`) so pipelined SUNRPC bytes after `Finished` are never over-read, wave-sized `min_complete` + `min_wait_usec` batching, O(1) slot pool, and post-CQE-burst deferred `conn_destroy`.
- **Generic Netlink & keyring ([src/genl.c](src/genl.c), [src/keyring.c](src/keyring.c))**: resolves `"handshake"` and its `"tlshd"` multicast group, binds with `connect(nl_pid = 0)` to block userspace spoofing, and reads kernel-keyring DER certificates and PSKs via `SYS_keyctl`.
- **TLS 1.3 KDF ([src/tls13_kdf.c](src/tls13_kdf.c))**: runtime-dispatched x86 SHA-NI (2-way interleaved), AVX-512VL 2-way SHA-384, precomputed constant RFC 8446 `HkdfLabel` schedules, AVX2/SSSE3 NSS keylog hex decoding, portable C23 scalar fallbacks, and `memset_explicit()` secret wiping.
- **Linux 6.18 NFSv4 contract**:
  - Disables server `NewSessionTicket` emission so `rec_seq` stays `0` and avoids the Linux 6.18 `net/sunrpc/xprtsock.c` 2-byte/workqueue post-handshake drain bug.
  - Requests client certificates optionally on the server: omits `HANDSHAKE_A_DONE_REMOTE_AUTH` when no client cert is sent (`XPT_PEER_AUTH = 0`, allowing `xprtsec=tls` while NFSD rejects `xprtsec=mtls`-only exports) and reports a non-zero peer identity only after full CA and EKU verification (`XPT_PEER_AUTH = 1`).
  - Enables `TLS_RX_EXPECT_NO_PAD = 1` after `TLS_RX` so the kernel can decrypt directly into SUNRPC `ITER_BVEC` page vectors (`rx_ctx->zc_capable = 1`).
- **Sans-I/O TLS 1.3 backends ([src/backends/](src/backends/))**:
  - `s2n` (default full RFC 9289 backend — `s2n-tls 1.7.12`, pooled `s2n_connection_wipe()` + `S2N_SELF_SERVICE_BLINDING`)
  - `awslc` (fastest X.509/mTLS backend — `AWS-LC 5.14.0`, negotiates `X25519MLKEM768` by default, lacks RFC 8446 raw external PSK)
  - `openssl` (`OpenSSL 3.5.9`, fastest external PSK backend, negotiates `X25519MLKEM768` by default)
  - `gnutls` (`GnuTLS 3.8.13`, direct `gnutls_record_get_state()` key/IV/seq extraction)
  - `mbedtls` (`mbedTLS 3.6.7`, smallest memory & library footprint)

## Using on NixOS

### Requirements

- **Linux 6.18+** kernel (`boot.kernelModules = [ "tls" ];`; the `handshake` Generic Netlink family is built in).
- **`nixos-unstable` / `nixpkgs-unstable`** for the `kettles` flake input (`glibc >= 2.43` for C23 `<stdlib.h>` / `<string.h>` functions and `aws-lc 5.x`). Hosts on stable NixOS (e.g. `nixos-26.05`) can follow `nixpkgs-unstable` just for `kettles`.

### 1. Add the flake input

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    kettles = {
      url = "github:Quince-Pie/kettles";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };
}
```

Available packages under `kettles.packages.${system}`:

| Package | Best for | External PSK | Default PQ KEX |
|---|---|---|---|
| `kettles-awslc` | Fastest X.509 / mTLS, smallest fast-path RSS | No | `X25519MLKEM768` |
| `kettles-s2n` (`default`) | Full RFC 9289 (X.509 + external PSK) | Yes | No (classical) |
| `kettles-openssl` | Full RFC 9289 + fastest external PSK | Yes | `X25519MLKEM768` |
| `kettles-gnutls` | GnuTLS deployments | Yes | No (classical) |
| `kettles-mbedtls` | Smallest memory footprint | Yes | No (classical) |

### 2. Configure the NixOS service

`kettles` is role-scoped: configure `[client]` on NFS clients, `[server]` on NFS servers, or both on dual-role hosts. Store-backed CA bundles and certificates can be referenced directly from `/nix/store`; keep private keys outside the Nix store (e.g. via `agenix`, `sops-nix`, or systemd credentials).

```nix
{
  lib,
  pkgs,
  kettles,
  ...
}:
let
  kettlesPkg = kettles.packages.${pkgs.stdenv.hostPlatform.system}.kettles-awslc;
  ini = pkgs.formats.ini { };

  # Client example (use `server = { ... };` on an NFS server, or both).
  configFile = ini.generate "kettles.conf" {
    debug.loglevel = 1;
    client = {
      "x509.truststore" = "${./pki/storage-ca.pem}";
      "x509.certificate" = "${./pki/client.pem}";
      "x509.private_key" = "/run/secrets/nfs-tls.key";
    };
    # Optional [engine] overrides (defaults: expect_no_pad = true,
    # require_alpn_sunrpc = true, max_conns = 128, timeout_ms = 10000).
  };
in
{
  boot.kernelModules = [ "tls" ];
  environment.etc."kettles/config".source = configFile;

  systemd.services.kettles = {
    description = "io_uring kTLS handshake daemon for NFSv4";
    unitConfig.DefaultDependencies = false;
    wantedBy = [
      "remote-fs.target"
      "multi-user.target"
    ];
    before = [
      "remote-fs-pre.target"
      "nfs-server.service"
      "shutdown.target"
    ];
    # Add your secret-decryption unit here if provisioning private_key at boot.
    after = [ "local-fs.target" ];
    conflicts = [ "shutdown.target" ];
    reloadTriggers = [ configFile ];
    serviceConfig = {
      Type = "exec";
      ExecStart = "${lib.getExe kettlesPkg} --config /etc/kettles/config";
      ExecReload = "${lib.getExe' pkgs.coreutils "kill"} -HUP $MAINPID";
      Restart = "on-failure";
      UMask = "0077";
      CapabilityBoundingSet = [ "CAP_NET_ADMIN" ];
      NoNewPrivileges = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      PrivateTmp = true;
      PrivateDevices = true;
      ProtectKernelTunables = true;
      ProtectKernelModules = true;
      ProtectKernelLogs = true;
      ProtectControlGroups = true;
      ProtectClock = true;
      ProtectHostname = true;
      ProtectProc = "invisible";
      ProcSubset = "pid";
      RestrictAddressFamilies = [ "AF_NETLINK" ];
      IPAddressDeny = "any";
      RestrictNamespaces = true;
      RestrictRealtime = true;
      RestrictSUIDSGID = true;
      LockPersonality = true;
      MemoryDenyWriteExecute = true;
      SystemCallArchitectures = "native";
      SystemCallFilter = [
        "@system-service"
        "~@privileged @resources"
      ];
    };
  };
}
```

### 3. Enable RPC-with-TLS on NFSv4.2 exports and mounts

Server:
```nix
services.nfs.server = {
  enable = true;
  exports = ''
    /export 10.0.1.2(rw,fsid=0,no_subtree_check,xprtsec=mtls)
  '';
};
```

Client:
```nix
fileSystems."/mnt/data" = {
  device = "10.0.1.3:/data";
  fsType = "nfs";
  options = [
    "nfsvers=4.2"
    "proto=tcp"
    "xprtsec=mtls"
    "nconnect=8"
    "_netdev"
  ];
};
```

### 4. Verify live handshakes and kTLS state

```sh
# Handshake outcomes, negotiated cipher, and key-exchange group
journalctl -u kettles -n 30 --no-pager

# Confirm TLS 1.3 kTLS + in-place RX decryption (no_pad_rx) on active NFS sockets
ss -tieH 'dport = :2049'    # on client (use 'sport = :2049' on server)

# Confirm zero kTLS decryption/padding violations
grep -E '^Tls(CurrTxSw|CurrRxSw|DecryptError|DecryptRetry|RxNoPadViolation)' /proc/net/tls_stat

# Live config/certificate reload without dropping in-flight handshakes
sudo systemctl reload kettles
```

## Build, Test & Static Analysis

```sh
nix develop                                       # GCC 16 + all 5 TLS libraries + QEMU/NFS tools
make -j check TLS_BACKEND=s2n                     # s2n | openssl | gnutls | mbedtls | awslc
make -j PROFILE=release check TLS_BACKEND=awslc   # -O2 -DNDEBUG release build + tests
make -j analyze TLS_BACKEND=s2n                   # GCC 16 -fanalyzer (-O2 -Werror; add LTO=1 for cross-TU IPA)

nix develop .#clang
make -j SANITIZE=address,undefined check TLS_BACKEND=s2n
make compile_commands.json TLS_BACKEND=s2n && make tidy TLS_BACKEND=s2n

nix fmt                                           # nixfmt + clang-format
nix build .#kettles-s2n                           # or kettles-awslc / kettles-openssl / kettles-gnutls / kettles-mbedtls
```

## Verifiable Linux 6.18.60 QEMU KVM Tests & Benchmarks

Reproduce all functional NFSv4.2-over-kTLS checks and comparative benchmarks inside a real **Linux 6.18.60** kernel under KVM (`-enable-kvm -cpu host -smp 4 -m 2G`, `nfs.localio_enabled=0`):

```sh
nix develop --command ./scripts/qemu-linux618.sh verify
nix develop --command ./scripts/qemu-linux618.sh bench
```

### Measured Results (Linux 6.18.60 KVM, AMD Ryzen 9 9950X3D, GCC 16.2.0 `-O2`, glibc 2.44)

#### 1. Real Linux 6.18.60 NFSv4.2-over-kTLS Verification (`scripts/qemu-linux618.sh verify`)
- `--probe` confirmed Linux 6.18.60 exact UAPI: `nr_opcodes=63`, `nr_reg_opcodes=36`, `setup_flags=0x7ffff`, `enter_flags=0xff`, `handshake_family_id=36`, `tlshd_mcgrp_id=15`.
- **All 5 TLS backends** (`s2n`, `openssl`, `gnutls`, `mbedtls`, `awslc`) passed real `mount.nfs4 -o vers=4.2,xprtsec=tls`, adversarial `xprtsec=tls` rejection on an `xprtsec=mtls`-only export, real `mount.nfs4 -o vers=4.2,xprtsec=mtls`, and 16 MiB write/drop_caches/read SHA-256 verification with `nfs.localio_enabled=N`.
- **Kernel keyring DER override** (`keyctl padd user ...` -> `mount.nfs4 -o vers=4.2,xprtsec=mtls,cert_serial=...,privkey_serial=...`) passed without default client cert/key files.
- **Adversarial rogue client cert** rejected cleanly (`EACCES`).
- **40 consecutive real NFSv4.2 mount+umount cycles** (20 `xprtsec=tls` + 20 `xprtsec=mtls`): `accepted=80 ok=80 fail=0 timeout=0 enters=332 sqes=1004 cqes=442` (`4.15` `io_uring_enter` syscalls per kernel handshake; 56% of SQEs skipped via `IOSQE_CQE_SKIP_SUCCESS`).
- **256 MiB bulk NFSv4.2 kTLS data path (`localio_enabled=N`)**: steady-state warmed `nopad_on` reps write `91–133 ms` (~1.9–2.8 GiB/s), read `141–155 ms` (~1.65–1.82 GiB/s), `TlsDecryptError=0`, `TlsDecryptRetry=0`, `TlsRxNoPadViolation=0`, `TlsCurrTxSw=0`, `TlsCurrRxSw=0`.

#### 2. 5-Way TLS Backend Shootout under Raw Linux 6.18 `io_uring`
*(Median of 3 repetitions × 256 loopback TCP+kTLS handshake pairs; ECDSA P-256; `ktls_verified=true` on 100% of pairs; true end-to-end client+server pair completion latency)*

| Backend | `tls` C=1 (hs/s / p50 µs) | `tls` C=16 (hs/s) | `mtls` C=1 (hs/s / p50 µs) | `mtls` C=16 (hs/s) | `psk` C=1 (hs/s / p50 µs) | `psk` C=16 (hs/s) | Peak RSS (C=1 / C=16) | Shared Libs | Ext. PSK |
|---|---|---|---|---|---|---|---|---|---|
| **AWS-LC 5.14.0** | **3,242.2** (**238.3**) | **3,680.3** | **2,476.2** (**332.8**) | **2,838.3** | N/A | N/A | 8.0 / 8.8 MiB | 8 | No |
| **s2n-tls 1.7.12** | **2,255.9** (**411.0**) | **2,660.9** | **1,743.7** (**548.6**) | **1,973.5** | 3,378.0 (**259.2**) | 3,829.3 | 10.0 / 13.7 MiB | 9 | Yes |
| **OpenSSL 3.5.9** | 1,949.9 (500.3) | 2,265.5 | 1,438.0 (690.4) | 1,629.8 | **3,580.7** (266.8) | **3,867.9** | 9.8 / 12.2 MiB | 7 | Yes |
| **GnuTLS 3.8.13** | 1,398.3 (713.8) | 1,485.8 | 937.2 (1,060.8) | 981.4 | 3,099.6 (307.6) | 3,237.1 | 6.9 / 7.6 MiB | 14 | Yes |
| **mbedTLS 3.6.7** | 497.2 (2,001.8) | 508.6 | 324.2 (3,076.2) | 329.7 | 1,069.1 (931.5) | 1,090.3 | **3.1 / 4.7 MiB** | **6** | Yes |

#### 3. Raw Linux 6.18 `io_uring` vs Matched-Semantics `epoll` + POSIX
*(Median of 3 repetitions × 256 pairs; true end-to-end pair completion)*

| Workload | `io_uring_618` hs/s | `epoll_posix` hs/s | `io_uring_618` p50 / p99 µs | `epoll_posix` p50 / p99 µs | Syscalls/pair (`uring` vs `epoll`) |
|---|---|---|---|---|---|
| `aws-lc` `tls` C=1 | 3,243.8 | 3,257.5 | **237** / **291** | 238 / 298 | **4.00** vs 27.00 (**6.75×**) |
| `aws-lc` `tls` C=16 | **3,704.9** | 3,635.8 | **3,020** / **3,627** | 3,255 / 3,927 | **0.25** vs 24.19 (**96.8×**) |
| `aws-lc` `tls` C=64 | **3,687.4** | 3,669.9 | **12,198** / **13,726** | 12,828 / 13,927 | **0.06** vs 24.05 (**385×**) |
| `aws-lc` `mtls` C=64 | **2,872.3** | 2,816.6 | 17,038 / **18,471** | 16,164 / 18,927 | **0.06** vs 24.05 (**385×**) |
| `openssl` `tls` C=64 | **2,159.2** | 2,082.8 | **26,978** / **30,642** | 29,305 / 32,161 | **0.06** vs 24.05 (**385×**) |
| `openssl` `psk` C=16 | **3,863.8** | 3,862.5 | **3,468** / **4,517** | 3,964 / 4,889 | **0.25** vs 24.19 (**96.8×**) |
| `openssl` `psk` C=64 | 3,853.8 | 3,868.5 | **13,812** / **17,606** | 15,584 / 17,648 | **0.06** vs 24.05 (**385×**) |
| `s2n-tls` `tls` C=16 | **2,477.9** | 2,426.7 | **5,893** / **7,297** | 6,420 / 7,845 | **0.25** vs 24.19 (**96.8×**) |
| `s2n-tls` `psk` C=64 | **3,398.4** | 3,125.4 | **15,317** / **20,878** | 16,321 / 22,711 | **0.06** vs 24.05 (**385×**) |

#### 4. `kettles-awslc` vs `ktls-utils 1.5.0` (2-VM Linux 6.18.60 NFSv4.2 mTLS)
*(Isolated 2-VM NixOS 26.05 Linux 6.18.60 KVM runs: `server` + `client`, 4 vCPUs / 2 GiB RAM each; identical ECDSA P-256 PKI, `xprtsec=mtls`, `X25519MLKEM768` via `ktls-utils` + GnuTLS/`leancrypto`, and `no_pad_rx` verified on both; median of 3 fresh-restart repetitions per workload; exact handshake counts from `/proc/net/tls_stat` `ΔTlsTxSw`; CPU/hs is cgroup v2 `cpu.stat` `Δusage_usec / ΔTlsTxSw` excluding one-time startup)*

| Workload | Metric | `ktls-utils 1.5.0` | `kettles-awslc` | Ratio |
|---|---|---|---|---|
| `nconnect=8`, `loglevel=1` *(20 cycles = 200 hs/side)* | Wall time | `5.323 s` *(5.25–5.37)* | **`1.702 s`** *(1.66–1.76)* | **3.13× faster** |
| | Server CPU/hs | `5,243 µs` *(1,361 u + 3,863 s)* | **`552 µs`** *(380 u + 138 s)* | **9.51× less CPU** |
| | Client CPU/hs | `5,720 µs` *(1,329 u + 4,342 s)* | **`531 µs`** *(376 u + 155 s)* | **10.77× less CPU** |
| `nconnect=8`, `loglevel=0` *(20 cycles = 200 hs/side)* | Wall time | `1.882 s` *(1.79–1.93)* | **`1.389 s`** *(1.37–1.44)* | **1.35× faster** |
| | Server CPU/hs | `2,153 µs` *(935 u + 1,218 s)* | **`485 µs`** *(346 u + 140 s)* | **4.44× less CPU** |
| | Client CPU/hs | `2,134 µs` *(1,026 u + 1,107 s)* | **`511 µs`** *(378 u + 133 s)* | **4.18× less CPU** |
| `nconnect=1`, `loglevel=0` *(40 cycles = 120 hs/side)* | Wall time | `2.690 s` *(2.64–2.71)* | **`2.378 s`** *(2.37–2.49)* | **1.13× faster** |
| | Server CPU/hs | `2,142 µs` *(867 u + 1,254 s)* | **`560 µs`** *(411 u + 155 s)* | **3.82× less CPU** |
| | Client CPU/hs | `2,087 µs` *(1,221 u + 867 s)* | **`607 µs`** *(455 u + 150 s)* | **3.44× less CPU** |

| Workload | Side | Daemon | Cgroup `memory.peak` | Cgroup `memory.current` | Main PID `VmRSS` (`RssAnon`) | `pids.peak` |
|---|---|---|---|---|---|---|
| `nconnect=8`, `loglevel=1` | Server | `ktls-utils 1.5.0` | `2.88 MiB` | `1.52 MiB` | `4.98 MiB` (`744 KiB`) | `3` |
| | Server | **`kettles-awslc`** | **`2.75 MiB`** | `2.11 MiB` | `5.41 MiB` (`852 KiB`) | **`1`** |
| | Client | `ktls-utils 1.5.0` | `3.01 MiB` | `1.70 MiB` | `5.06 MiB` (`744 KiB`) | `3` |
| | Client | **`kettles-awslc`** | **`2.69 MiB`** | `1.93 MiB` | `5.41 MiB` (`868 KiB`) | **`1`** |
| `nconnect=8`, `loglevel=0` | Server | `ktls-utils 1.5.0` | `2.86 MiB` | `1.77 MiB` | `5.04 MiB` (`740 KiB`) | `3` |
| | Server | **`kettles-awslc`** | **`2.67 MiB`** | `1.74 MiB` | `5.38 MiB` (`852 KiB`) | **`1`** |
| | Client | `ktls-utils 1.5.0` | `2.85 MiB` | `1.51 MiB` | `5.02 MiB` (`740 KiB`) | `3` |
| | Client | **`kettles-awslc`** | **`2.69 MiB`** | `1.73 MiB` | `5.39 MiB` (`868 KiB`) | **`1`** |
| `nconnect=1`, `loglevel=0` | Server | `ktls-utils 1.5.0` | **`2.73 MiB`** | `1.55 MiB` | `5.10 MiB` (`740 KiB`) | `2` |
| | Server | `kettles-awslc` | `2.94 MiB` | `1.77 MiB` | `5.37 MiB` (`844 KiB`) | **`1`** |
| | Client | `ktls-utils 1.5.0` | **`2.63 MiB`** | `1.54 MiB` | `5.13 MiB` (`740 KiB`) | `2` |
| | Client | `kettles-awslc` | `2.86 MiB` | `1.68 MiB` | `5.39 MiB` (`856 KiB`) | **`1`** |

- At `loglevel=1`, `ktls-utils` spends ~3.1–3.6 ms/hs on per-handshake logging and journal/syslog syscalls; at `loglevel=0` (zero logging on both), `kettles` still cuts server/client CPU by **4.4× / 4.2×** at `nconnect=8` (~2.7× less user CPU, ~8–9× less kernel CPU).
- Peak cgroup memory is within ~200–300 KiB on both contenders at low concurrency: `kettles` peaks 5–12% lower at `nconnect=8` with `pids.peak = 1`, while `ktls-utils` peaks ~200 KiB lower at `nconnect=1` because `kettles` keeps its `io_uring` rings and active slot buffers resident in-process instead of freeing ephemeral forked children.

## Material Limits

- **Linux 6.18 SUNRPC `KeyUpdate`**: Linux 6.18 `net/handshake` and `net/sunrpc` do not yet support post-handshake TLS 1.3 `KeyUpdate` rekeying; peers sending `KeyUpdate` trigger `-EKEYEXPIRED` on the client or connection drop on NFSD.
- **`AWS-LC` external PSK**: `aws-lc 5.14.0` does not expose RFC 8446 raw external PSK APIs (`supports_external_psk = false`); select `TLS_BACKEND=s2n` (default) or `openssl` when PSK is required.
- **Single-connection loopback C=1**: on modern non-KPTI CPUs where raw syscalls cost ~100–250 ns and ECDSA crypto dominates (~90% of wall time), unbatched `C=1` `io_uring` matches `epoll` on `aws-lc` p50/p99 (`237 / 291 µs` vs `238 / 298 µs`) at 6.75× fewer syscalls (`4.00` vs `27.00`), while decisively winning throughput, tail latency, and syscall count (**96.8×–385×** fewer syscalls) under concurrency (`C=16`, `C=64`).

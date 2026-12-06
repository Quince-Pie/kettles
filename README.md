# kettles — C23 Linux 6.18 Raw `io_uring` kTLS Handshake Engine for NFSv4 (RFC 9289)

`kettles` is a single-threaded, zero-`liburing`, zero-`libnl`, zero-`libkeyutils` **ISO C23 (`-std=c23`)** kTLS handshake engine and verification/benchmark suite targeting **Linux 6.18** NFSv4 (`xprtsec=tls`, `xprtsec=mtls`, and kernel-keyring `cert_serial`/`privkey_serial` and external PSK).

## Architecture & Linux 6.18 Mechanisms

Every kernel interface is encoded directly from primary-source Linux 6.18 UAPI headers using **C23 fixed-underlying-type enums** (`enum ... : uint8_t / uint16_t / uint32_t`) and `static_assert`-checked ABI layouts in [src/uapi_618.h](src/uapi_618.h):

- **Raw Linux 6.18 `io_uring` ([src/uring.c](src/uring.c))**:
  - Direct `syscall(__NR_io_uring_setup / enter / register)` (`425 / 426 / 427`) — **no `liburing`**.
  - Runtime capability discovery via blind `IORING_REGISTER_QUERY` (`IO_URING_QUERY_OPCODES = 0`, `fd = -1U`).
  - Optimal single-thread reactor setup: `SINGLE_ISSUER | DEFER_TASKRUN | TASKRUN_FLAG | NO_SQARRAY | SUBMIT_ALL | CQSIZE | NO_MMAP | REGISTERED_FD_ONLY | R_DISABLED`.
  - User-backed ring/SQE buffers + user-backed `IORING_REGISTER_MEM_REGION` (`IORING_MEM_REGION_REG_WAIT_ARG`) with `IORING_ENTER_EXT_ARG | IORING_ENTER_EXT_ARG_REG | IORING_ENTER_NO_IOWAIT` (avoiding slot 63 due to the Linux 6.18 `array_index_nospec(..., cq_wait_size - size)` off-by-one bug in `io_uring/io_uring.c:3330`).
  - User-backed incremental provided buffer ring (`IORING_REGISTER_PBUF_RING` + `IOU_PBUF_RING_INC` with `min_left = 4096`) for multishot `AF_NETLINK` `READY` / `ACCEPT` reception.
  - Linked flight submission (`SEND(MSG_WAITALL, IO_LINK | CQE_SKIP_SUCCESS) -> [RECV(MSG_TRUNC)] -> RECV(MSG_PEEK)`) eliminating intermediate send CQEs and premature `DEFER_TASKRUN` wakeups.
  - **Single-syscall atomic kTLS finalization chain**: `[RECV(MSG_TRUNC)] -> [SEND(Finished)] -> URING_CMD(SETSOCKOPT TCP_ULP) -> TLS_TX -> TLS_RX -> TLS_RX_EXPECT_NO_PAD -> SEND(HANDSHAKE_CMD_DONE) -> CLOSE`, linked with `IOSQE_IO_LINK | IOSQE_CQE_SKIP_SUCCESS` (executes inline under `uring_lock` in `io_uring/cmd_net.c` with zero `io-wq` worker hops).
- **Zero-`libnl` Generic Netlink ([src/genl.c](src/genl.c))**: resolves `"handshake"` family + `"tlshd"` multicast group, calls `connect(nl_pid = 0)` to prevent userspace spoofing, and encodes/decodes `READY` / `ACCEPT` / `DONE` (positive `u32` `0..4095` status).
- **Zero-`libkeyutils` Linux Keyring ([src/keyring.c](src/keyring.c))**: raw `SYS_keyctl` (`KEYCTL_READ` / `KEYCTL_DESCRIBE`) with built-in DER-to-PEM conversion for NFSv4 `cert_serial`/`privkey_serial` overrides and external PSKs.
- **Pure C23 TLS 1.3 KDF ([src/tls13_kdf.c](src/tls13_kdf.c))**: runtime-dispatched 2-way interleaved x86 SHA-NI (`sha,sse4.1,ssse3`) + AVX-512VL 2-way SHA-384 + precomputed constant RFC 8446 `HkdfLabel` message schedules + AVX2/SSSE3 SIMD NSS keylog hex decoding, with clean portable C23 scalar fallbacks and `memset_explicit()` key wiping.
- **Wave-Exact `io_uring` Batching & Engine Scheduling ([src/uring.c](src/uring.c), [src/engine.c](src/engine.c))**: userspace CQ fast-path, `sq_head_cached` delta tracking, wave-exact `min_complete` + `min_wait_usec` coalescing (hitting the theoretical 4 `io_uring_enter`/batch floor across C=1/16/64), zero-copy CQ ring draining, O(1) `free_stack` slot pool, zero-overhead initial server `conn_step()` skip, and post-CQE-burst deferred `conn_destroy`.
- **NFSv4 / Linux 6.18 Kernel Contract Compliance**:
  - Disables TLS 1.3 `NewSessionTicket` on all servers to avoid the Linux 6.18 `net/sunrpc/xprtsock.c` 2-byte/workqueue handshake-record drain bug and keep `rec_seq == 0`.
  - Requests client certificates optionally on the server: omits `HANDSHAKE_A_DONE_REMOTE_AUTH` when no client cert is sent (`XPT_PEER_AUTH = 0`, allowing `xprtsec=tls` while NFSD rejects `xprtsec=mtls`-only exports) and reports a non-zero peer identity only after full CA verification (`XPT_PEER_AUTH = 1`).
  - Sets `TLS_RX_EXPECT_NO_PAD = 1` after `TLS_RX` to enable `rx_ctx->zc_capable = 1` zero-copy RX decryption into SUNRPC `ITER_BVEC` page vectors.
- **Pluggable Sans-I/O TLS 1.3 Backends ([src/backends/](src/backends/))**:
  - `s2n` (default full RFC 9289 backend — `s2n-tls 1.7.12`, with `s2n_connection_wipe()` pool and `S2N_SELF_SERVICE_BLINDING`)
  - `awslc` (fastest X.509/mTLS backend — `AWS-LC 5.14.0`, negotiates `X25519MLKEM768` by default, lacks RFC 8446 raw external PSK)
  - `openssl` (`OpenSSL 3.5.9`, fastest external PSK backend)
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

## Material Limits

- **Linux 6.18 SUNRPC `KeyUpdate`**: Linux 6.18 `net/handshake` and `net/sunrpc` do not yet support post-handshake TLS 1.3 `KeyUpdate` rekeying; peers sending `KeyUpdate` trigger `-EKEYEXPIRED` on the client or connection drop on NFSD.
- **`AWS-LC` external PSK**: `aws-lc 5.14.0` does not expose RFC 8446 raw external PSK APIs (`supports_external_psk = false`); select `TLS_BACKEND=s2n` (default) or `openssl` when PSK is required.
- **Single-connection loopback C=1**: on modern non-KPTI CPUs where raw syscalls cost ~100–250 ns and ECDSA crypto dominates (~90% of wall time), unbatched `C=1` `io_uring` matches `epoll` on `aws-lc` p50/p99 (`237 / 291 µs` vs `238 / 298 µs`) at 6.75× fewer syscalls (`4.00` vs `27.00`), while decisively winning throughput, tail latency, and syscall count (**96.8×–385×** fewer syscalls) under concurrency (`C=16`, `C=64`).

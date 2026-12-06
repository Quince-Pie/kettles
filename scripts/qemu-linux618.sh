#!/usr/bin/env bash
set -euo pipefail

# Reproducible Linux 6.18.60 QEMU KVM verification & benchmark launcher for kettles.
# Usage: scripts/qemu-linux618.sh [verify|bench|all]
#
# Boots a real Linux 6.18.60 kernel under KVM (-cpu host), mounts /nix/store (ro)
# and the workspace over virtio-9p, loads 6.18.60 kTLS + NFSv4/NFSD modules with
# localio_enabled=0, and executes scripts/guest-verify-618.sh.

MODE="${1:-all}"
WORKDIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

KERNEL="${KETTLES_KERNEL:-$(for p in /nix/store/*-linux-6.18.*/bzImage; do [ -f "$p" ] && printf '%s\t%s\n' "$(basename "$(dirname "$p")" | sed 's/.*-linux-//')" "$p"; done | sort -V | tail -n1 | cut -f2 || true)}"
KVER="$(basename "$(dirname "$KERNEL")" | sed -n 's/.*-linux-\(6\.18\.[0-9]*\).*/\1/p')"
MODROOT="${KETTLES_MODULES:-$(ls -1d /nix/store/*-linux-${KVER}-modules/lib/modules/${KVER} 2>/dev/null | tail -n1 || true)}"

if [[ -z "$KERNEL" || ! -f "$KERNEL" ]]; then
    echo "ERROR: Linux 6.18 bzImage not found. Set KETTLES_KERNEL=/path/to/bzImage" >&2
    exit 1
fi
if [[ -z "$MODROOT" || ! -d "$MODROOT" ]]; then
    echo "ERROR: Linux 6.18 modules directory not found. Set KETTLES_MODULES=/path/to/lib/modules/6.18.x" >&2
    exit 1
fi

BUSYBOX="$(command -v busybox)"
QEMU="$(command -v qemu-system-x86_64)"
mkdir -p "$WORKDIR/results/linux-6.18.60"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

ROOT="$TMPDIR/initramfs"
mkdir -p "$ROOT"/{bin,sbin,dev,proc,sys,etc,tmp,run,mnt,export,work,bootmods,nix/store,var/lib/nfs/rpc_pipefs}

# Copy busybox + its minimal glibc runtime libraries at exact /nix/store paths
cp "$BUSYBOX" "$ROOT/bin/busybox"
chmod +x "$ROOT/bin/busybox"
for app in sh ash mount umount insmod mkdir mknod chmod chown cp mv rm ln cat ls ps kill sleep \
           grep sed awk cut tr sort uniq head tail wc dd xzcat poweroff ip hostname dmesg sha256sum \
           stat date printf true false test env usleep; do
    ln -sf busybox "$ROOT/bin/$app"
done

while IFS= read -r lib; do
    [[ -n "$lib" && -e "$lib" ]] || continue
    mkdir -p "$ROOT$(dirname "$lib")"
    cp -L "$lib" "$ROOT$lib"
done < <(ldd "$BUSYBOX" | awk '{for (i=1;i<=NF;i++) if ($i ~ /^\/nix\/store\//) print $i}')

# Decompress minimal boot modules needed to mount 9p virtio (/nix/store and /work)
BOOT_MODS=(
    "kernel/drivers/virtio/virtio_ring.ko.xz"
    "kernel/drivers/virtio/virtio.ko.xz"
    "kernel/drivers/virtio/virtio_pci_legacy_dev.ko.xz"
    "kernel/drivers/virtio/virtio_pci_modern_dev.ko.xz"
    "kernel/drivers/virtio/virtio_pci.ko.xz"
    "kernel/fs/netfs/netfs.ko.xz"
    "kernel/net/9p/9pnet.ko.xz"
    "kernel/net/9p/9pnet_virtio.ko.xz"
    "kernel/fs/9p/9p.ko.xz"
)
for rel in "${BOOT_MODS[@]}"; do
    src="$MODROOT/$rel"
    base="$(basename "$rel" .xz)"
    if [[ -f "$src" ]]; then
        xz -dc "$src" > "$ROOT/bootmods/$base"
    else
        echo "WARN: boot module not found (maybe built-in): $src" >&2
    fi
done

# Export host devShell PATH + module path to guest
cat > "$ROOT/etc/kettles-guest.env" <<EOF
export GUEST_PATH="$PATH:/bin:/sbin"
export GUEST_MODROOT="$MODROOT"
export GUEST_MODE="$MODE"
EOF

cat > "$ROOT/init" <<'INITEOF'
#!/bin/sh
set -eu
export PATH=/bin:/sbin

mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /var/lib/nfs
mount -t tmpfs tmpfs /export
mount -t tmpfs tmpfs /mnt

for ko in virtio_ring.ko virtio.ko virtio_pci_legacy_dev.ko virtio_pci_modern_dev.ko \
          virtio_pci.ko netfs.ko 9pnet.ko 9pnet_virtio.ko 9p.ko; do
    if [ -f "/bootmods/$ko" ]; then
        insmod "/bootmods/$ko" || true
    fi
done

mount -t 9p -o trans=virtio,version=9p2000.L,ro,msize=1048576,cache=loose nixstore /nix/store
mount -t 9p -o trans=virtio,version=9p2000.L,msize=1048576,cache=none workspace /work

. /etc/kettles-guest.env
export PATH="$GUEST_PATH"

RC=0
sh /work/scripts/guest-verify-618.sh "$GUEST_MODE" "$GUEST_MODROOT" || RC=$?
echo "KETTLES_GUEST_EXIT=$RC"
sync || true
poweroff -f
INITEOF
chmod +x "$ROOT/init"

INITRD="$TMPDIR/initramfs.cpio"
(cd "$ROOT" && find . -print0 | cpio --null -o --format=newc --quiet > "$INITRD")

echo "=== Booting Linux 6.18 QEMU KVM ($KERNEL) mode=$MODE ==="
LOG="$WORKDIR/results/linux-6.18.60/qemu-${MODE}.log"
"$QEMU" \
    -enable-kvm \
    -cpu host \
    -smp 4 \
    -m 2G \
    -nographic \
    -no-reboot \
    -kernel "$KERNEL" \
    -initrd "$INITRD" \
    -append "console=ttyS0 panic=-1 quiet" \
    -virtfs "local,path=/nix/store,mount_tag=nixstore,security_model=none,readonly=on" \
    -virtfs "local,path=$WORKDIR,mount_tag=workspace,security_model=none" \
    | tee "$LOG"

if ! grep -q "KETTLES_GUEST_EXIT=0" "$LOG"; then
    echo "ERROR: Guest verification failed (see $LOG)" >&2
    exit 1
fi

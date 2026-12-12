#!/bin/bash
# No host root, TUN, Docker, KVM, or network namespace privileges needed.
set -euo pipefail
export LAB=$(cd "$(dirname "$0")" && pwd)
export SEED=${1:-43177} REPEATS=${2:-1}
[[ $SEED =~ ^[0-9]+$ && $REPEATS =~ ^[1-6]$ ]] || { echo "Usage: bash lab/rebuild.sh SEED REPEATS (1-6)"; exit 2; }
if (( REPEATS > 3 )) && [[ -z ${NT_INTERRUPT:-} ]]; then
    echo 'For >15 slots use supervision: NT_INTERRUPT=0 (no injected exit)'; exit 2
fi
if [[ -n ${NT_INTERRUPT:-} ]]; then
    [[ $NT_INTERRUPT =~ ^(0|[1-9][0-9]?)$ && $NT_INTERRUPT -le $((REPEATS*5)) ]] || exit 2
fi
cd "$LAB/.."
mkdir -p build/cache
cd build
mkdir "batch-$SEED"
export CACHE="$PWD/cache"
fetch() {
    local hash=$1 file="$CACHE/$2" url=$3
    if [[ ! -f $file ]]; then
        curl --retry 3 -fsSL --max-time 300 -o "$file.part" "$url"
        mv "$file.part" "$file"
    fi
    printf '%s  %s\n' "$hash" "$file" | sha256sum -c -
}
export -f fetch
xargs -P 6 -n 3 bash -ec 'fetch "$@"' _ <"$LAB/sources.lock"
if [[ ! -e ready ]]; then
    mkdir -p pkg
    for f in cache/*.deb; do dpkg-deb -x "$f" pkg; done
    tar -xzf cache/ue.tar.gz
    export CPLUS_INCLUDE_PATH="$PWD/pkg/usr/include" LIBRARY_PATH="$PWD/pkg/usr/lib/x86_64-linux-gnu"
    export CMAKE_BUILD_PARALLEL_LEVEL=${JOBS:-4}
    make -C UERANSIM-3.2.7
    touch ready
fi
source "$LAB/env.sh"
for f in pkg/usr/bin/{open5gs-*,qemu-system-x86_64,tshark,mongod,tcpdump,ping} UERANSIM*/build/nr-{ue,gnb}; do
    if ldd "$f" | grep 'not found'; then echo "Missing runtime for $f"; exit 1; fi
done
# New initramfs for every boot. Keep the cache outside it.
if [[ -d root ]]; then mv root "batch-$SEED/previous-root"; fi
bash "$LAB/image.sh"
if [[ -d "batch-$SEED/previous-root" ]]; then rm -rf "batch-$SEED/previous-root"; fi
out="batch-$SEED"
qemu-system-x86_64 -L pkg/usr/share/qemu -bios pkg/usr/share/seabios/bios-256k.bin \
    -nodefaults -no-reboot -display none -serial stdio -m 4096 -smp 4 \
    -cpu max -accel tcg,thread=multi -kernel pkg/boot/vmlinuz-* -initrd initrd \
    -append 'console=ttyS0 quiet panic=1' -nic none \
    -virtfs local,path="$out",mount_tag=lab,security_model=none,id=lab -device virtio-rng-pci
grep -qx success "$out/result"
cd ..
if [[ -n ${NT_INTERRUPT:-} ]]; then
    exec python3 -m lab.audit "build/$out/cases" "build/$out/report"
fi
python3 -m ntrace evaluate "build/$out/cases" -o "build/$out/report" --check

#!/bin/bash
set -eu
source "$LAB/env.sh"
mkdir -p root/{dev,sys,proc,tmp,run,share,etc,var/log/open5gs,usr/{lib/x86_64-linux-gnu,bin,libexec/coreutils},db}
cd root
ln -sfn usr/bin bin; ln -sfn usr/bin sbin; ln -sfn usr/lib lib; mkdir -p lib64; ln -sfn /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 lib64/ld-linux-x86-64.so.2
echo "127.0.0.1 localhost" > etc/hosts
echo "root:x:0:0:root:/:/bin/sh" > etc/passwd
echo "root:x:0:" > etc/group
cp -r ../pkg/etc/{open5gs,freeDiameter} etc/
cp -r ../pkg/usr/lib/x86_64-linux-gnu/freeDiameter lib/x86_64-linux-gnu/
cp /usr/bin/{bash,python3.13,ip,stdbuf} ../pkg/usr/bin/{busybox,open5gs-*,mongod,tcpdump,ping} bin/
cp /usr/libexec/coreutils/libstdbuf.so usr/libexec/coreutils/
ln -sf python3.13 bin/python3; ln -sf busybox bin/sh
mkdir -p usr/lib/python3/dist-packages
cp -r /usr/lib/python3.13 usr/lib/
cp -r ../pkg/usr/lib/python3/dist-packages/{pymongo,bson} ../pkg/usr/lib/python3/dist-packages/yaml usr/lib/python3/dist-packages/
find usr/lib -name __pycache__ -type d -prune -exec rm -rf {} +
for m in netfs 9pnet 9p 9pnet_virtio tun veth crc32c_generic libcrc32c udp_tunnel ip6_udp_tunnel sctp;do xz -dc $(find ../pkg/usr/lib/modules -name "$m.ko.xz"|head -1) > "$m.ko";done
cp ../UERANSIM*/build/nr-{ue,gnb} bin/
ldd bin/* usr/lib/python3.13/lib-dynload/*.so usr/lib/python3/dist-packages/yaml/*.so lib/x86_64-linux-gnu/freeDiameter/*.fdx 2>/dev/null|awk '/=> \//{print $3}'|sort -u|xargs -r -I@ cp -L @ lib/x86_64-linux-gnu/
cp -L /lib/x86_64-linux-gnu/{ld-linux-x86-64.so.2,libnss_files.so.2,libnss_dns.so.2,libstdc++.so.6} lib/x86_64-linux-gnu/
cat > init <<'INIT'
#!/bin/sh
export PATH=/bin:/usr/bin LC_ALL=C HOME=/tmp
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mkdir -p /dev/pts /dev/shm
mount -t devpts devpts /dev/pts
mount -t tmpfs tmpfs /dev/shm
for m in netfs 9pnet 9p 9pnet_virtio tun veth crc32c_generic libcrc32c udp_tunnel ip6_udp_tunnel sctp; do insmod /$m.ko; done
mount -t 9p -o trans=virtio,version=9p2000.L,msize=262144 lab /share
ip link set lo up
cd /lab
touch /etc/ntrace-guest
if bash guest.sh; then
    echo success > /share/result
else
    echo failed > /share/result
    cp /tmp/nt/*.out /share/
fi
sync
poweroff -f
INIT
mkdir -p lab
cp "$LAB"/{guest.sh,collect.py,start.sh,supervise.py} ../UERANSIM*/config/open5gs-{ue,gnb}.yaml lab/
printf '%s %s %s\n' "$SEED" "$REPEATS" "${NT_INTERRUPT:-off}" >lab/params
chmod +x init
find . | cpio -o -H newc > ../initrd

#!/bin/bash
# Run exclusively inside a fresh, disposable, offline VM.
set -euo pipefail
[[ -e /etc/ntrace-guest ]] || { echo "Use the dedicated NTrace VM"; exit 1; }
mkdir -p /tmp/nt /db /var/log/open5gs
cd /tmp/nt
ip link set lo up
ip tuntap add name ogstun mode tun
ip addr add 10.45.0.1/16 dev ogstun
ip -6 addr add 2001:db8:cafe::1/48 dev ogstun
ip link set ogstun up
for ns in ue dn; do
    ip netns add "$ns"
    ip link add "$ns"0 type veth peer name eth0 netns "$ns"
    ip link set "$ns"0 up
    ip -n "$ns" link set lo up
    ip -n "$ns" link set eth0 up
done
ip addr add 192.0.2.1/30 dev ue0
ip -n ue addr add 192.0.2.2/30 dev eth0
ip addr add 198.51.100.1/30 dev dn0
ip -n dn addr add 198.51.100.2/30 dev eth0
ip -n dn route add 10.45.0.0/16 via 198.51.100.1
echo 1 >/proc/sys/net/ipv4/ip_forward
ip netns exec dn sh -c 'for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > "$f"; done'
for nf in nrf scp upf udr udm ausf nssf bsf pcf smf amf; do
    sed -e 's/ue: 1024/ue: 64/' -e '/^  freeDiameter:/d' /etc/open5gs/"$nf".yaml > "$nf".yaml
    open5gs-"$nf"d -c "$nf".yaml > "$nf".out 2>&1 &
    echo "$!" > "$nf".pid
    case "$nf" in nrf|scp) sleep 1;; esac
done
sleep 5
for f in *.pid; do kill -0 "$(cat "$f")" || { tail -10 "${f%.pid}.out"; exit 1; }; done

#!/bin/bash
set -euo pipefail
mongod --dbpath /db --logpath /tmp/mongod.log --bind_ip 127.0.0.1 --wiredTigerCacheSizeGB 0.25 --fork
bash start.sh
sleep 4
read -r seed repeats slot <params
if [[ "$slot" != off ]]; then
    exec python3 supervise.py /share/cases "$seed" "$repeats" "$slot"
fi
python3 collect.py /share/cases "$seed" "$repeats"

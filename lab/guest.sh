#!/bin/bash
set -euo pipefail
mongod --dbpath /db --logpath /tmp/mongod.log --bind_ip 127.0.0.1 --wiredTigerCacheSizeGB 0.25 --fork
bash start.sh
sleep 4
read -r seed repeats <params
python3 collect.py /share/cases "$seed" "$repeats"

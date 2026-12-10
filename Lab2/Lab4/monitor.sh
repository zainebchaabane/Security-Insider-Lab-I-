#!/bin/bash

MAP="/sys/fs/bpf/stats_map"

while true; do
    clear

    echo "======================================"
    echo "       REAL-TIME XDP CLASSIFIER"
    echo "======================================"
    date
    echo

    sudo bpftool -j map dump pinned "$MAP" | python3 -c '
import json
import sys

data = json.load(sys.stdin)

stats = {
    entry["formatted"]["key"]: entry["formatted"]["value"]
    for entry in data
}

no_match = stats.get(0, 0)
benign = stats.get(1, 0)
ddos = stats.get(2, 0)

print(f"BENIGN packets                 : {benign}")
print(f"DDoS packets                   : {ddos}")
print("--------------------------------------")
print(f"Total classified packets       : {benign + ddos}")
'

    sleep 1
done


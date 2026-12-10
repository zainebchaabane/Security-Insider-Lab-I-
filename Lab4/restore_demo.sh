
#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")"

echo "======================================"
echo "       RESTORING XDP DEMO"
echo "======================================"

# Check required files
for file in ddos_xdp.o populate_map.py; do
    if [[ ! -f "$file" ]]; then
        echo "ERROR: Missing $file"
        exit 1
    fi
done

# 1. Recreate network namespaces
echo "[1/6] Setting up network namespaces..."
./setup_namespaces.sh

# 2. Mount BPF filesystem
echo "[2/6] Preparing BPF filesystem..."
mkdir -p /sys/fs/bpf

if ! mountpoint -q /sys/fs/bpf; then
    mount -t bpf bpf /sys/fs/bpf
fi

# 3. Remove old pins if present
echo "[3/6] Preparing BPF pins..."
rm -f /sys/fs/bpf/ddos_xdp_stats
rm -f /sys/fs/bpf/flow_map
rm -f /sys/fs/bpf/stats_map
rm -f /sys/fs/bpf/prediction_map
# 4. Load XDP program and create maps
echo "[4/6] Loading XDP program and maps..."
bpftool prog load ddos_xdp.o \
    /sys/fs/bpf/ddos_xdp_stats \
    type xdp \
    pinmaps /sys/fs/bpf


# Get dynamically assigned IDs
PROG_ID=$(bpftool prog show pinned /sys/fs/bpf/ddos_xdp_stats | sed -n '1s/:.*//p')
FLOW_ID=$(bpftool map show pinned /sys/fs/bpf/flow_map | sed -n '1s/:.*//p')
STATS_ID=$(bpftool map show pinned /sys/fs/bpf/stats_map | sed -n '1s/:.*//p')
PRED_ID=$(bpftool map show pinned /sys/fs/bpf/prediction_map | sed -n '1s/:.*//p')
echo "Program ID: $PROG_ID"
echo "Flow map ID: $FLOW_ID"
echo "Stats map ID: $STATS_ID"
echo "Prediction map ID: $PRED_ID"
# 5. Populate flow map
echo "[5/6] Populating flow map..."
.venv/bin/python populate_map.py

# 6. Pin program/maps in receiver namespace and attach XDP
echo "[6/6] Attaching XDP program..."

ip netns exec receiver sh -c "
    mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
bpftool prog pin id $PROG_ID /sys/fs/bpf/ddos_xdp &&
bpftool map pin id $FLOW_ID /sys/fs/bpf/flow_map &&
bpftool map pin id $STATS_ID /sys/fs/bpf/stats_map &&
bpftool map pin id $PRED_ID /sys/fs/bpf/prediction_map &&
ip link set dev veth-receiver xdp pinned /sys/fs/bpf/ddos_xdp
"

echo
echo "======================================"
echo "       RESTORATION COMPLETE"
echo "======================================"

ip netns exec receiver ip -details link show dev veth-receiver

echo
echo "Statistics:"
bpftool map dump pinned /sys/fs/bpf/stats_map

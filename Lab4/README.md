# Lab 4 – DDoS Defense (Filtration,configuration of eBPF/XDP)

## Overview

This lab implements a real-time DDoS detection and mitigation pipeline using machine learning and eBPF/XDP.

Building on the machine-learning models trained in the previous labs using CICIDS2017, the objective is to apply a trained classifier to live network traffic and filter packets based on its predictions.
![Lab Architecture](/screenshots/demo.mp4) 

The pipeline consists of:

1. **Traffic Capture:** Capture incoming network packets.
2. **Flow Extraction:** Use PyCICFlowMeter to extract network-flow features.
3. **Classification:** Apply the exported machine-learning Decision Tree classifier to classify traffic as benign or DDoS.
4. **Filtering:** Use an eBPF/XDP program to apply packet-filtering decisions in the Linux kernel.

The objective is to demonstrate the complete cycle from live traffic capture to classification and kernel-level filtering.

## Architecture
![Lab Architecture](/screenshots/graph.png) 

```text
Live Network Traffic
        |
        v
  Packet Capture
        |
        v
  PyCICFlowMeter
        |
        v
  Flow Feature Extraction
        |
        v
  Machine Learning Classifier
        |
        v
  eBPF Maps
        |
        v
   XDP Filtering
        |
   +----+----+
   |         |
   v         v
 XDP_PASS  XDP_DROP
 Benign     DDoS
 Traffic    Traffic
```

## Machine Learning Model

The classifier is based on the Decision Tree model trained in the previous lab using the CICIDS2017 dataset.

The model is exported for integration with the eBPF/XDP implementation.

The exported model must use the same feature selection, feature ordering, scaling, and numerical representation as the original training pipeline to ensure consistent predictions.
## Setup and Execution

### 1. Clone the repository

```bash
git clone https://github.com/zainebchaabane/Security-Insider-Lab-I-.git
cd Security-Insider-Lab-I-
cd Lab4
```

### 2. Install System Dependencies

Update the package lists and install the required system dependencies:

```bash
sudo apt update

sudo apt install -y \
    curl git \
    clang llvm \
    libbpf-dev \
    bpftool \
    iproute2 \
    gcc \
    make \
    linux-libc-dev
```

### 3. Install uv

Install the Python package and project manager `uv`:

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

Restart the terminal or reload your shell configuration if necessary.

### 4. Set Up the Python Environment

Install Python 3.12.16:

```bash
uv python install 3.12.16
```

Create a virtual environment:

```bash
uv venv --python 3.12.16
```

Install the project dependencies:

```bash
uv pip install --python .venv/bin/python -r requirements.txt
```

### 5. Compile the XDP Program

Compile the XDP source code using Clang's BPF target:

```bash
clang -O2 -g -target bpf \
    -I/usr/include/$(gcc -dumpmachine) \
    -c ddos_xdp.c \
    -o ddos_xdp.o
```

The generated `ddos_xdp.o` file contains the compiled eBPF program and the integer Decision Tree implementation.

### 6. Configure Network Namespaces and Load XDP

Run the setup script:

```bash
sudo ./restore_demo.sh
```

This script:

1. Creates the sender and receiver network namespaces.
2. Configures the virtual Ethernet interfaces.
3. Loads the compiled XDP program.
4. Initializes the eBPF maps.
5. Attaches the XDP program to the receiver interface.

**Important:** Run `restore_demo.sh` every time you want to restart the experiment and recreate the network environment.

---

## 7. Run the Real-Time Detection and Classification Pipeline

After loading the XDP program, execute the following command from the repository root:

```bash
sudo ip netns exec receiver bash -c '
set -euo pipefail

PROJECT_DIR="$(pwd)"
BPF_FS="/sys/fs/bpf"

echo "[1/4] Preparing BPF filesystem..."

mkdir -p "$BPF_FS"
mountpoint -q "$BPF_FS" || mount -t bpf bpf "$BPF_FS"

echo "[2/4] Discovering BPF maps..."

get_map_id() {
    bpftool -j map show | python3 -c "
import json, sys
maps = json.load(sys.stdin)
matches = [m for m in maps if m.get(\"name\") == \"$1\"]
if len(matches) != 1:
    raise SystemExit(\"Expected exactly one map named $1\")
print(matches[0][\"id\"])
"
}

FLOW_ID=$(get_map_id flow_map)
STATS_ID=$(get_map_id stats_map)
PRED_ID=$(get_map_id prediction_map)

echo "Flow map:       $FLOW_ID"
echo "Stats map:      $STATS_ID"
echo "Prediction map: $PRED_ID"

echo "[3/4] Pinning BPF maps..."

rm -f "$BPF_FS/flow_map" "$BPF_FS/stats_map" "$BPF_FS/prediction_map"

bpftool map pin id "$FLOW_ID" "$BPF_FS/flow_map"
bpftool map pin id "$STATS_ID" "$BPF_FS/stats_map"
bpftool map pin id "$PRED_ID" "$BPF_FS/prediction_map"

echo "[4/4] Starting real-time pipeline..."

cd "$PROJECT_DIR"
exec .venv/bin/python -u run.py -i veth-receiver
'
```

Keep this terminal running.

The application captures traffic, extracts flow features, preprocesses them, performs classification, and updates the eBPF maps.


Open a **second terminal** from the repository root and execute:

```bash
sudo ./monitor.sh
```

Keep this terminal running alongside the detection pipeline.

The monitoring script displays classification results and XDP statistics, allowing you to observe traffic processing and filtering activity in real time.

---

## 8. Test the Pipeline with Normal TCP Traffic

Use four separate terminals for this experiment.

### Terminal 1 – Detection Pipeline

Keep the real-time detection pipeline running from Step 7.


### Terminal 2 – TCP Server

Start a TCP echo server inside the receiver namespace:

```bash
sudo ip netns exec receiver python3 -u -c '
import socket

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("192.168.56.2", 8082))
s.listen(1)

print("Listening on port 8082...")

conn, addr = s.accept()
print("Connected:", addr)

while True:
    data = conn.recv(4096)
    if not data:
        break
    conn.sendall(data)

conn.close()
s.close()
'
```

The server listens for incoming TCP connections on port `8082` and echoes received messages back to the client.

### Terminal 3 – TCP Client

Generate normal TCP traffic from the sender namespace:

```bash
sudo ip netns exec sender python3 -u -c '
import socket
import time

s = socket.socket()
s.connect(("192.168.56.2", 8082))

print("Connected to echo server")

for i in range(100):
    data = b"X" * 100
    s.sendall(data)
    response = s.recv(100)
    print(f"Sent and received: {i + 1}")
    time.sleep(0.2)

s.close()
print("Traffic generation completed")
'
```

The client sends 100 TCP messages to the receiver and expects an echo response for each message.



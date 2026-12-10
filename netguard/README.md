# Lab 4 – NetGuard: Real-Time DDoS Detection

## Overview

This lab implements a real-time IPv4 TCP/UDP traffic classification pipeline using eBPF/XDP, PyCICFlowMeter and a trained Decision Tree. NetGuard provides a web interface for monitoring the predictions produced by the kernel. The experiment runs in isolated Linux network namespaces using normal TCP traffic.

## Project structure

```text
Lab4/
├── backend/
│   ├── ddos_xdp.c             # XDP classifier and packet filtering
│   ├── run.py                 # Live capture and feature preprocessing
│   ├── netguard_bridge.py      # SQLite integration
│   ├── restore_demo.sh         # Load XDP and prepare maps
│   ├── setup_namespaces.sh     # Virtual network setup
│   ├── populate_map.py         # Initialize feature map from sample CSVs
│   ├── monitor.sh              # Kernel packet statistics
│   ├── requirements.txt
│   ├── captures/               # Sample CSVs required by restore_demo.sh
│   └── model/                  # Trained model, preprocessing and C header
└── frontend/
    ├── app.py                  # Flask application and REST API
    ├── init_db.py              # SQLite initialization
    ├── templates/
    └── static/
```

## Architecture

```text
TCP/UDP packets → PyCICFlowMeter → Scaling and selection of 20 features
                                         ↓
                                      flow_map
                                         ↓
Subsequent packets → XDP integer Decision Tree → XDP_PASS / XDP_DROP
                                         ↓
                                  prediction_map
                                         ↓
                           Python bridge → SQLite → Flask → NetGuard
```

Packets without matching features initially pass. Once features are available, XDP classifies subsequent matching packets. Label `0` represents benign traffic (pass), and label `1` represents DDoS traffic (drop). The dashboard displays the latest available prediction for each observed directional flow, rather than counting every packet as a separate flow.

## 1. Installation

Use a Linux machine or Kali Linux VM with eBPF/XDP support and sudo access. Run the following from the `Lab4` directory:

```bash
sudo apt update
sudo apt install -y curl git clang llvm libbpf-dev bpftool iproute2 gcc make linux-libc-dev netcat-openbsd
curl -LsSf https://astral.sh/uv/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
cd backend
uv python install 3.12.16
uv venv --python 3.12.16
uv pip install --python .venv/bin/python -r requirements.txt
uv pip install --python .venv/bin/python Flask
chmod +x *.sh
```

The model artifacts and the sample `captures/live_flows.csv` and `captures/selected_live_features.csv` must be retained. The restoration script uses these CSVs to populate the initial feature map.

## 2. Compile and restore the XDP environment

From `Lab4/backend`:

```bash
clang -O2 -g -target bpf -I/usr/include/$(gcc -dumpmachine) -c ddos_xdp.c -o ddos_xdp.o
sudo ./restore_demo.sh
```

The script recreates the dedicated `sender` and `receiver` namespaces and loads the XDP program. Do not run it while another experiment is using these namespaces.

| Namespace | Interface | IPv4 address |
|---|---|---|
| sender | veth-sender | 192.168.56.1 |
| receiver | veth-receiver | 192.168.56.2 |

Check the attachment and note the map IDs:

```bash
sudo ip netns exec receiver ip -details link show veth-receiver
sudo bpftool map show
```

## 3. Initialize the dashboard database

From `Lab4/backend`, as the normal user:

```bash
.venv/bin/python ../frontend/init_db.py
```

## 4. Start the live detection pipeline (Terminal 1)

From `Lab4/backend`, enter the receiver namespace:

```bash
sudo ip netns exec receiver bash
```

Run the following in that same shell to ensure the maps are accessible. Replace `FLOW_ID`, `STATS_ID` and `PRED_ID` with the numeric IDs printed by `bpftool map show` or the restoration script. If a pin already exists, verify it refers to the correct ID before proceeding.

```bash
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
# Run each pin command only if its destination does not already exist.
bpftool map pin id FLOW_ID /sys/fs/bpf/flow_map
bpftool map pin id STATS_ID /sys/fs/bpf/stats_map
bpftool map pin id PRED_ID /sys/fs/bpf/prediction_map
ls /sys/fs/bpf
.venv/bin/python -u run.py -i veth-receiver
```

Keep this terminal running. Map IDs are assigned dynamically; do not assume they remain the same after rebooting.

## 5. Start NetGuard (Terminal 2)

Open another terminal in `Lab4/backend`:

```bash
.venv/bin/python ../frontend/app.py
```

Open http://127.0.0.1:5000 in a browser. Select the latest live session, set a monitoring duration (e.g. 300 seconds), and click **Start Monitoring**. This controls dashboard polling; the capture itself is started separately in Terminal 1. Refresh the page if a new session is not listed. Chart.js is loaded from a CDN and requires browser access to it.

## 6. Generate normal TCP traffic (Terminals 3 and 4)

Start a receiver:

```bash
sudo ip netns exec receiver nc -l -p 8082
```

In another terminal, enter the sender namespace:

```bash
sudo ip netns exec sender bash
(for i in {1..100}; do echo hello; sleep 0.3; done) | nc 192.168.56.2 8082
```

This sends normal traffic over a persistent TCP connection for approximately 30 seconds. The live pipeline requires at least 10 packets before processing an active flow. Short connections may finish before a prediction can be generated. No attack-generation tools are required. Stop netcat with Ctrl+C when finished.

## 7. Verify the results

Use the actual numeric map IDs from Step 2:

```bash
sudo bpftool map dump id PRED_ID
sudo bpftool map dump id STATS_ID
```

The statistics map uses key `0` for packets without matching features, key `1` for benign packets and key `2` for DDoS packets. The prediction map uses value `0` for benign and `1` for DDoS. These two maps measure different things: packet counters versus directional flow predictions.

The Python terminal should report kernel classifications when predictions are retrieved. The dashboard provides session selection, flow details, statistics, charts and CSV export. To troubleshoot the database/API, visit:

- `http://127.0.0.1:5000/api/sessions`
- `http://127.0.0.1:5000/api/flows/<session_id>`
- `http://127.0.0.1:5000/api/statistics/<session_id>`

Replace `<session_id>` with the actual session number. If the prediction map contains data but the dashboard is empty, check the Python terminal for lookup or database errors and verify the selected session. Keep `backend` and `frontend` as sibling directories so the database bridge resolves the correct path.

## 8. Stop the experiment

Stop the traffic generator, receiver, Python pipeline and Flask application with Ctrl+C in their respective terminals. To recreate the environment for another run, repeat the restoration and launch steps. Generated databases, virtual environments, object files and Python caches are not required in the repository.

## Validation and limitations

Normal TCP traffic was tested in the isolated namespace environment. One observed test produced 69 benign packet classifications, zero DDoS classifications and 205 packets without matching features. A genuine benign flow prediction was also observed in the kernel prediction map. These are runtime observations, not model accuracy metrics. The complete dashboard integration still requires end-to-end verification; no live attack-detection performance is claimed from this normal-traffic test.


import socket
import struct
import subprocess

import numpy as np
import pandas as pd
import joblib


RAW_FILE = "captures/live_flows.csv"
FEATURE_FILE = "captures/selected_live_features.csv"
MAP_PATH = "/sys/fs/bpf/flow_map"


def float32_to_uint32(values):
    """Encode float32 values using the same ordered representation
    used when exporting the Decision Tree thresholds."""

    values = np.asarray(values, dtype=np.float32)

    if not np.all(np.isfinite(values)):
        raise ValueError("NaN or infinity found in features")

    bits = values.view(np.uint32)

    ordered = np.where(
        (bits & np.uint32(0x80000000)) != 0,
        ~bits,
        bits ^ np.uint32(0x80000000)
    )

    return ordered.astype(np.uint32)


def create_flow_key(row):
    """Build the 16-byte key matching struct flow_key in C."""

    src_ip = socket.inet_aton(row["Source IP"])
    dst_ip = socket.inet_aton(row["Destination IP"])

    src_port = int(row["Source Port"])
    dst_port = int(row["Destination Port"])
    protocol = int(row["Protocol"])

    return (
        src_ip
        + dst_ip
        + struct.pack("!HHB3x", src_port, dst_port, protocol)
    )


def update_bpf_map(key, value):
    """Insert one key/value pair into the pinned BPF map."""

    command = [
        "bpftool", "map", "update",
        "pinned", MAP_PATH,
        "key", "hex",
        *[f"{b:02x}" for b in key],
        "value", "hex",
        *[f"{b:02x}" for b in value]
    ]

    subprocess.run(command, check=True)


def main():

    # Load both CSV files
    raw = pd.read_csv(RAW_FILE)
    selected = pd.read_csv(FEATURE_FILE)

    # Load the expected feature order
    preprocessing = joblib.load("model/preprocessing.joblib")
    expected_features = preprocessing["selected_features"]

    # Basic validation
    if len(raw) != len(selected):
        raise ValueError("Raw and selected CSV row counts differ")

    if selected.columns.tolist() != expected_features:
        raise ValueError("Selected feature order does not match training!")

    if selected.shape[1] != 20:
        raise ValueError("Expected exactly 20 Decision Tree features")

    print(f"Flows to insert: {len(raw)}")
    print(f"Features per flow: {selected.shape[1]}")

    # Convert the 20 scaled float32 values to ordered uint32
    encoded_features = float32_to_uint32(
        selected.to_numpy(dtype=np.float32)
    )

    inserted = 0

    for index in range(len(raw)):

        # Key: flow identity
        key = create_flow_key(raw.iloc[index])

        # Value: corresponding 20 encoded features
        value = struct.pack(
            "<20I",
            *encoded_features[index].tolist()
        )

        # Insert into kernel map
        update_bpf_map(key, value)

        inserted += 1

    print(f"\nSuccessfully inserted {inserted} flows.")
    print("BPF map:", MAP_PATH)


if __name__ == "__main__":
    main()

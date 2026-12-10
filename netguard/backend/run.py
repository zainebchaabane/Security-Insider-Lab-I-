
import argparse
import csv
import json
import socket
import struct
import subprocess
import time
from pathlib import Path
from netguard_bridge import (
    start_session,
    save_prediction,
    end_session,
)

import joblib
import numpy as np
import pandas as pd

from pycicflowmeter import FlowMeter
from pycicflowmeter.writer import (
    FlowCsvWriter,
    CICFLOWMETER_HEADER,
    KEY_ALIASES,
)


BASE_DIR = Path(__file__).resolve().parent
MODEL_DIR = BASE_DIR / "model"
CAPTURE_DIR = BASE_DIR / "captures"

PREPROCESSING_PATH = MODEL_DIR / "preprocessing.joblib"

MAP_PATH = "/sys/fs/bpf/flow_map"
PREDICTION_MAP_PATH = "/sys/fs/bpf/prediction_map"


# --------------------------------------------------
# 1. Convert float32 features to ordered uint32
# --------------------------------------------------

def float32_to_uint32(values):
    """
    Convert float32 bit patterns into ordered uint32 values.

    Must match the transformation used to generate
    ddos_dt_integer.h.
    """

    values = np.asarray(values, dtype=np.float32)

    if not np.all(np.isfinite(values)):
        raise ValueError("Non-finite feature value detected.")

    bits = values.view(np.uint32)

    return np.where(
        (bits & 0x80000000) != 0,
        ~bits,
        bits ^ 0x80000000
    ).astype(np.uint32)


# --------------------------------------------------
# 2. Parse PyCICFlowMeter canonical flow key
# --------------------------------------------------

def parse_flow_key(flow_key):
    """
    Expected format:
    192.168.56.1:49600->192.168.56.2:8080 (TCP)
    """

    try:
        endpoints, protocol_part = flow_key.rsplit(" (", 1)
        protocol_name = protocol_part.rstrip(")")

        src_endpoint, dst_endpoint = endpoints.split("->", 1)

        src_ip, src_port = src_endpoint.rsplit(":", 1)
        dst_ip, dst_port = dst_endpoint.rsplit(":", 1)

        protocol_map = {
            "TCP": 6,
            "UDP": 17,
        }

        if protocol_name not in protocol_map:
            raise ValueError(
                f"Unsupported protocol: {protocol_name}"
            )

        return (
            src_ip,
            int(src_port),
            dst_ip,
            int(dst_port),
            protocol_map[protocol_name],
        )

    except Exception as exc:
        raise ValueError(
            f"Cannot parse flow key: {flow_key}"
        ) from exc


# --------------------------------------------------
# 3. Build XDP flow-map key
# --------------------------------------------------

def create_flow_key(
    src_ip,
    src_port,
    dst_ip,
    dst_port,
    protocol,
):
    """
    C structure:

    struct flow_key {
        __u32 src_ip;
        __u32 dst_ip;
        __u16 src_port;
        __u16 dst_port;
        __u8 protocol;
        __u8 pad[3];
    };

    IP addresses and ports are stored in network byte order.
    """

    return (
        socket.inet_aton(src_ip)
        + socket.inet_aton(dst_ip)
        + struct.pack(
            "!HHB3x",
            src_port,
            dst_port,
            protocol,
        )
    )


# --------------------------------------------------
# 4. BPF map operations
# --------------------------------------------------

def update_bpf_map(key, value):

    key_hex = [f"{byte:02x}" for byte in key]
    value_hex = [f"{byte:02x}" for byte in value]

    command = [
        "bpftool",
        "map",
        "update",
        "pinned",
        MAP_PATH,
        "key",
        "hex",
        *key_hex,
        "value",
        "hex",
        *value_hex,
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"BPF map update failed: {result.stderr.strip()}"
        )


def delete_prediction(key):
    """
    Delete an old prediction before replacing the
    corresponding flow features.

    XDP will create a fresh prediction after processing
    a subsequent matching packet.
    """

    key_hex = [f"{byte:02x}" for byte in key]

    command = [
        "bpftool",
        "map",
        "delete",
        "pinned",
        PREDICTION_MAP_PATH,
        "key",
        "hex",
        *key_hex,
    ]

    subprocess.run(
        command,
        capture_output=True,
        text=True,
    )


# --------------------------------------------------
# 5. Read predictions produced by XDP in the kernel
# --------------------------------------------------

def lookup_prediction(key):
    """
    Read the latest prediction stored by XDP.

    prediction_map:
        0 = BENIGN
        1 = DDoS
    """

    key_hex = [f"{byte:02x}" for byte in key]

    command = [
        "bpftool",
        "-j",
        "map",
        "lookup",
        "pinned",
        PREDICTION_MAP_PATH,
        "key",
        "hex",
        *key_hex,
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
    )

    if result.returncode != 0:
        return None

    try:
        data = json.loads(result.stdout)
        value = data.get("formatted", data)["value"]

        if isinstance(value, list):
            value = int.from_bytes(bytes(value), "little")

        prediction = int(value)

        if prediction not in (0, 1):
            return None

        return prediction

    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        return None


def read_flow_predictions(flow_key):
    """
    Read predictions for both directions of a flow.
    """

    (
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        protocol,
    ) = parse_flow_key(flow_key)

    directions = [
        (
            "forward",
            create_flow_key(
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                protocol,
            ),
        ),
        (
            "reverse",
            create_flow_key(
                dst_ip,
                dst_port,
                src_ip,
                src_port,
                protocol,
            ),
        ),
    ]

    predictions = []

    for direction, key in directions:

        prediction = lookup_prediction(key)

        if prediction is not None:

            label = "DDoS" if prediction == 1 else "BENIGN"

            predictions.append(
                (direction, prediction, label)
            )

    return predictions


# --------------------------------------------------
# 6. Main
# --------------------------------------------------

def main():

    parser = argparse.ArgumentParser(
        description="Live PyCICFlowMeter to XDP DDoS pipeline"
    )

    parser.add_argument(
        "-i",
        "--interface",
        required=True,
        help="Network interface to capture",
    )

    args = parser.parse_args()

    CAPTURE_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    raw_file = CAPTURE_DIR / "live_flows.csv"
    selected_file = CAPTURE_DIR / "selected_live_features.csv"
    encoded_file = CAPTURE_DIR / "encoded_live_features.npy"

    # ----------------------------------------------
    # Check BPF maps
    # ----------------------------------------------

    for map_path in (MAP_PATH, PREDICTION_MAP_PATH):

        if not Path(map_path).exists():
            raise FileNotFoundError(
                f"BPF map not found: {map_path}\n"
                "Run this program in the namespace where "
                "the BPF maps are pinned."
            )

    # ----------------------------------------------
    # Load preprocessing artifact
    # ----------------------------------------------

    preprocessing = joblib.load(PREPROCESSING_PATH)

    scaler = preprocessing["scaler"]
    scaling_columns = preprocessing["scaling_columns"]
    selected_features = preprocessing["selected_features"]

    if len(selected_features) != 20:
        raise ValueError(
            f"Expected 20 selected features, "
            f"got {len(selected_features)}"
        )

    if scaler.n_features_in_ != len(scaling_columns):
        raise ValueError(
            "Scaler feature count does not match scaling_columns."
        )

    print("Preprocessing loaded successfully.")
    print("Scaling columns:", len(scaling_columns))
    print("Selected features:", len(selected_features))

    # ----------------------------------------------
    # Initialize CSV writers
    # ----------------------------------------------

    raw_writer = FlowCsvWriter(str(raw_file))

    selected_handle = open(
        selected_file,
        "w",
        newline="",
    )

    selected_writer = csv.writer(selected_handle)

    selected_writer.writerow(selected_features)

    # ----------------------------------------------
    # Counters and state
    # ----------------------------------------------

    encoded_flows = []

    flow_count = 0
    map_updates = 0
    errors = 0
    active_flow_updates = 0

    meter = None

    # Active-flow tracking
    last_updated_packets = {}

    # Avoid printing the same prediction repeatedly
    last_reported_predictions = {}

    # ----------------------------------------------
    # 7. Shared flow preprocessing and BPF update
    # ----------------------------------------------

    def process_flow(flow_key, vector):

        nonlocal map_updates

        # Translate PyCICFlowMeter feature names
        raw_values = {}

        for column in CICFLOWMETER_HEADER[7:]:

            internal_name = KEY_ALIASES.get(
                column,
                column,
            )

            if internal_name not in vector:
                raise ValueError(
                    f"Missing PyCICFlowMeter feature: "
                    f"{column} "
                    f"(expected key: {internal_name})"
                )

            raw_values[column] = vector[internal_name]

        raw_values["Protocol"] = vector["Protocol"]

        X = pd.DataFrame([raw_values])

        # Validate preprocessing columns
        required_columns = list(
            dict.fromkeys(
                scaling_columns + selected_features
            )
        )

        missing = [
            column
            for column in required_columns
            if column not in X.columns
        ]

        if missing:
            raise ValueError(
                f"Missing preprocessing columns: {missing}"
            )

        # Apply the original MinMaxScaler
        X[scaling_columns] = scaler.transform(
            X[scaling_columns]
        )

        # Retrieve the exact 20 selected features
        X_selected = X[selected_features].astype(
            np.float32
        )

        if X_selected.shape != (1, 20):
            raise ValueError(
                f"Unexpected feature shape: {X_selected.shape}"
            )

        # Convert to ordered uint32
        encoded = float32_to_uint32(
            X_selected.to_numpy()
        )[0]

        # Build BPF map value
        value = struct.pack(
            "<20I",
            *[int(x) for x in encoded],
        )

        # Parse canonical flow key
        (
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            protocol,
        ) = parse_flow_key(flow_key)

        # Build forward and reverse map keys
        forward_key = create_flow_key(
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            protocol,
        )

        reverse_key = create_flow_key(
            dst_ip,
            dst_port,
            src_ip,
            src_port,
            protocol,
        )

        

        # Insert both directions into XDP map
        update_bpf_map(
            forward_key,
            value,
        )

        update_bpf_map(
            reverse_key,
            value,
        )

        map_updates += 2

        return X_selected, encoded

    # ----------------------------------------------
    # 8. Finalized flow callback
    # ----------------------------------------------

    def on_flow_finalized(flow_key, last_seen_us, vector):

        nonlocal flow_count, errors

        try:

            print(f"\nFinalized flow: {flow_key}")

            # Retrieve original FlowStats object
            flow = meter.analyzer.flows[flow_key]

            start_time_us = flow.start_time

            # Save original PyCICFlowMeter flow
            raw_writer.write_row(
                flow_key,
                start_time_us or 0,
                vector,
            )

            raw_writer._file.flush()

            # Preprocess and update XDP
            X_selected, encoded = process_flow(
                flow_key,
                vector,
            )

            # Save finalized features
            selected_writer.writerow(
                X_selected.iloc[0].tolist()
            )

            selected_handle.flush()

            encoded_flows.append(encoded)

            flow_count += 1

            last_updated_packets.pop(
                flow_key,
                None,
            )

            print("Features scaled and selected: OK")
            print("Encoded features:", len(encoded))
            print("BPF map updates: 2")
            print("Finalized flow processed successfully.")

        except Exception as exc:

            errors += 1

            print(
                f"\nERROR processing finalized flow "
                f"{flow_key}: {exc}"
            )

    # ----------------------------------------------
    # 9. Active-flow update configuration
    # ----------------------------------------------

    MIN_PACKETS = 10

    ACTIVE_SCAN_INTERVAL = 1.0

    MIN_NEW_PACKETS = 5

    last_scan = [0.0]

    # ----------------------------------------------
    # 10. Start live capture with active updates
    # ----------------------------------------------

    # ----------------------------------------------
    # 10. Start live capture with active updates
    # ----------------------------------------------

    session_id = start_session(args.interface)

    try:
        meter = FlowMeter(
        output=str(raw_file),
        on_flow_finalized=on_flow_finalized,
    )

        # Preserve the original analyzer callback
        original_packet_callback = (
            meter.analyzer.packet_callback
        )

        def packet_callback_with_updates(packet):

            nonlocal active_flow_updates, errors

            # First update PyCICFlowMeter statistics
            original_packet_callback(packet)

            now = time.monotonic()

            # Scan active flows periodically
            if now - last_scan[0] < ACTIVE_SCAN_INTERVAL:
                return

            last_scan[0] = now

            # Inspect a snapshot of active flows
            for flow_key, flow in list(
                meter.analyzer.flows.items()
            ):

                packet_count = flow.packet_count

                # Require enough packets
                if packet_count < MIN_PACKETS:
                    continue

                # ----------------------------------
                # Read latest XDP kernel prediction
                # ----------------------------------

                try:

                    predictions = read_flow_predictions(
                        flow_key
                    )

                    for direction, prediction, label in predictions:

                        prediction_key = (
                            flow_key,
                            direction,
                        )

                        previous_prediction = (
                            last_reported_predictions.get(
                                prediction_key
                            )
                        )

                        if prediction != previous_prediction:
                            save_prediction(
                            session_id,
                            flow_key,
                            direction,
                            prediction,
                            )


                            print("\n----------------------------------------")
                            print("XDP KERNEL CLASSIFICATION")
                            print("----------------------------------------")
                            print("Flow:", flow_key)
                            print("Direction:", direction)
                            print("Prediction:", label)
                            print("Numeric label:", prediction)
                            print("----------------------------------------\n")

                            last_reported_predictions[
                                prediction_key
                            ] = prediction

                except Exception as exc:

                    errors += 1

                    print(
                        f"\nERROR reading XDP prediction "
                        f"for {flow_key}: {exc}"
                    )

                # ----------------------------------
                # Check whether features need updating
                # ----------------------------------

                previous_count = last_updated_packets.get(
                    flow_key,
                    0,
                )

                if (
                    packet_count - previous_count
                    < MIN_NEW_PACKETS
                ):
                    continue

                try:

                    # Get current incomplete-flow features
                    vector = flow.feature_vector()

                    # Preprocess and update BPF map
                    process_flow(
                        flow_key,
                        vector,
                    )

                    last_updated_packets[flow_key] = (
                        packet_count
                    )

                    active_flow_updates += 1

                    print(
                        f"Active flow updated: {flow_key} "
                        f"({packet_count} packets)"
                    )

                except Exception as exc:

                    errors += 1

                    print(
                        f"\nERROR updating active flow "
                        f"{flow_key}: {exc}"
                    )

        # Install wrapper before starting capture
        meter.analyzer.packet_callback = (
            packet_callback_with_updates
        )

        print("\n========================================")
        print(" LIVE PY CICFLOWMETER -> XDP PIPELINE")
        print("========================================")
        print("Interface:", args.interface)
        print("Feature map:", MAP_PATH)
        print("Prediction map:", PREDICTION_MAP_PATH)
        print("Classification: Decision Tree inside XDP")
        print("Labels: 0 = BENIGN, 1 = DDoS")
        print("Minimum packets per active flow:", MIN_PACKETS)
        print(
            "Active scan interval:",
            ACTIVE_SCAN_INTERVAL,
            "seconds",
        )
        print(
            "Minimum new packets between updates:",
            MIN_NEW_PACKETS,
        )
        print("Press CTRL+C to stop capture.")
        print("========================================\n")

        meter.start_live(args.interface)

    except KeyboardInterrupt:

        print("\nCapture interrupted by user.")

    finally:
        end_session(session_id)
        # ------------------------------------------
        # Save finalized encoded feature vectors
        # ------------------------------------------

        if encoded_flows:

            encoded_array = np.asarray(
                encoded_flows,
                dtype=np.uint32,
            )

        else:

            encoded_array = np.empty(
                (0, 20),
                dtype=np.uint32,
            )

        np.save(
            encoded_file,
            encoded_array,
        )

        # ------------------------------------------
        # Close output files
        # ------------------------------------------

        try:
            raw_writer._file.close()
        except Exception:
            pass

        selected_handle.close()

        # ------------------------------------------
        # Final summary
        # ------------------------------------------

        print("\n========================================")
        print("PIPELINE SUMMARY")
        print("========================================")
        print("Finalized flows:", flow_count)
        print("Active-flow updates:", active_flow_updates)
        print("BPF map updates:", map_updates)
        print("Processing errors:", errors)
        print("Encoded finalized feature shape:", encoded_array.shape)
        print("Raw flows:", raw_file)
        print("Selected finalized features:", selected_file)
        print("Encoded finalized features:", encoded_file)
        print("========================================")


if __name__ == "__main__":
    main()

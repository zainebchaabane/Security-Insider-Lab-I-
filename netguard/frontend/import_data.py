
import csv
import sqlite3
import math
from pathlib import Path
from datetime import datetime

BASE_DIR = Path(__file__).resolve().parent

DB_PATH = BASE_DIR / "database" / "netguard.db"
CSV_PATH = BASE_DIR / "data" / "traffic.csv"

MAX_ROWS = 1000

PROTOCOLS = {
    "6": "TCP",
    "17": "UDP",
    "1": "ICMP",
    "58": "ICMPv6"
}


# Handle missing and infinite numerical values

def safe_number(value):
    try:
        number = float(value)
        return number if math.isfinite(number) else None
    except (ValueError, TypeError):
        return None


conn = sqlite3.connect(DB_PATH)
conn.execute("PRAGMA foreign_keys = ON")

cursor = conn.cursor()

# Create an offline capture session

cursor.execute("""
    INSERT INTO capture_sessions (
        interface,
        model,
        started_at,
        status,
        data_mode
    )
    VALUES (?, ?, ?, ?, ?)
""", (
    "Offline dataset",
    None,
    datetime.now().isoformat(),
    "importing",
    "offline"
))

session_id = cursor.lastrowid
count = 0

# Read the original dataset

with open(CSV_PATH, encoding="utf-8-sig", newline="") as file:

    reader = csv.DictReader(file)

    # Remove unnecessary spaces from column names
    reader.fieldnames = [
        name.strip() for name in reader.fieldnames
    ]

    for row in reader:

        if count >= MAX_ROWS:
            break

        protocol = row["Protocol"].strip()

        cursor.execute("""
            INSERT INTO network_flows (
                session_id,
                original_flow_id,
                timestamp,
                source_ip,
                source_port,
                destination_ip,
                destination_port,
                protocol,
                flow_duration,
                fwd_packets,
                bwd_packets,
                bytes_per_second,
                packets_per_second,
                actual_label,
                prediction,
                confidence
            )
            VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?, ?
            )
        """, (
            session_id,
            row["Flow ID"],
            row["Timestamp"].strip(),
            row["Source IP"],
            safe_number(row["Source Port"]),
            row["Destination IP"],
            safe_number(row["Destination Port"]),
            PROTOCOLS.get(protocol, protocol),
            safe_number(row["Flow Duration"]),
            safe_number(row["Total Fwd Packets"]),
            safe_number(row["Total Backward Packets"]),
            safe_number(row["Flow Bytes/s"]),
            safe_number(row["Flow Packets/s"]),
            row["Label"].strip(),
            None,
            None
        ))

        count += 1


# Mark the import as completed

cursor.execute("""
    UPDATE capture_sessions
    SET status = ?, ended_at = ?
    WHERE session_id = ?
""", (
    "completed",
    datetime.now().isoformat(),
    session_id
))

conn.commit()

# Display import summary

print(f"Session ID: {session_id}")
print(f"Successfully imported {count} network flows.")

cursor.execute("""
    SELECT actual_label, COUNT(*)
    FROM network_flows
    WHERE session_id = ?
    GROUP BY actual_label
""", (session_id,))

print("\nLabel distribution:")

for label, total in cursor.fetchall():
    print(f"{label}: {total}")

conn.close()

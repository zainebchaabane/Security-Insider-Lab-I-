
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent

DB_PATH = (
    BASE_DIR.parent
    / "frontend"
    / "database"
    / "netguard.db"
)


def get_connection():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def current_time():
    return datetime.now(timezone.utc).isoformat()


# Create a new live capture session

def start_session(interface):

    conn = get_connection()

    try:
        cursor = conn.execute("""
            INSERT INTO capture_sessions
            (interface, model, started_at, status, data_mode)
            VALUES (?, ?, ?, ?, ?)
        """, (
            interface,
            "Decision Tree",
            current_time(),
            "running",
            "live"
        ))

        session_id = cursor.lastrowid
        conn.commit()

        return session_id

    finally:
        conn.close()


# Store the prediction received from XDP

def save_prediction(session_id, flow_key, direction, prediction):

    if prediction not in (0, 1):
        raise ValueError("Invalid prediction")

    endpoints, protocol = flow_key.rsplit(" (", 1)
    protocol = protocol.rstrip(")")

    source, destination = endpoints.split("->", 1)

    src_ip, src_port = source.rsplit(":", 1)
    dst_ip, dst_port = destination.rsplit(":", 1)

    if direction == "reverse":
        src_ip, dst_ip = dst_ip, src_ip
        src_port, dst_port = dst_port, src_port

    elif direction != "forward":
        raise ValueError("Invalid flow direction")

    label = "Malicious" if prediction == 1 else "Normal"

    original_flow_id = (
        f"{src_ip}:{src_port}->"
        f"{dst_ip}:{dst_port} ({protocol})"
    )

    conn = get_connection()

    try:
        conn.execute("BEGIN IMMEDIATE")

        # Check whether the directional flow already exists

        existing = conn.execute("""
            SELECT flow_id
            FROM network_flows
            WHERE session_id = ?
            AND original_flow_id = ?
        """, (
            session_id,
            original_flow_id
        )).fetchone()

        if existing:

            conn.execute("""
                UPDATE network_flows
                SET prediction = ?
                WHERE flow_id = ?
            """, (
                label,
                existing[0]
            ))

        else:

            conn.execute("""
                INSERT INTO network_flows
                (
                    session_id,
                    original_flow_id,
                    timestamp,
                    source_ip,
                    source_port,
                    destination_ip,
                    destination_port,
                    protocol,
                    prediction
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                session_id,
                original_flow_id,
                current_time(),
                src_ip,
                int(src_port),
                dst_ip,
                int(dst_port),
                protocol,
                label
            ))

        conn.commit()

    finally:
        conn.close()


# Mark the capture session as completed

def end_session(session_id):

    conn = get_connection()

    try:
        conn.execute("""
            UPDATE capture_sessions
            SET ended_at = ?, status = ?
            WHERE session_id = ?
        """, (
            current_time(),
            "completed",
            session_id
        ))

        conn.commit()

    finally:
        conn.close()

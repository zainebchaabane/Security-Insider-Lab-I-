
import sqlite3
from pathlib import Path

# Database location

BASE_DIR = Path(__file__).resolve().parent
DB_DIR = BASE_DIR / "database"
DB_DIR.mkdir(exist_ok=True)

DB_PATH = DB_DIR / "netguard.db"

# Connect to SQLite

conn = sqlite3.connect(DB_PATH)
conn.execute("PRAGMA foreign_keys = ON")
conn.execute("PRAGMA journal_mode = WAL")

cursor = conn.cursor()

# Table 1: Capture sessions

cursor.execute("""
    CREATE TABLE IF NOT EXISTS capture_sessions (
        session_id INTEGER PRIMARY KEY AUTOINCREMENT,
        interface TEXT,
        duration INTEGER,
        model TEXT,
        started_at TEXT,
        ended_at TEXT,
        status TEXT NOT NULL DEFAULT 'idle',
        data_mode TEXT NOT NULL
            CHECK (data_mode IN ('offline', 'live', 'test'))
    )
""")

# Table 2: Network flows

cursor.execute("""
    CREATE TABLE IF NOT EXISTS network_flows (
        flow_id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id INTEGER NOT NULL,
        original_flow_id TEXT,
        timestamp TEXT,
        source_ip TEXT,
        source_port INTEGER,
        destination_ip TEXT,
        destination_port INTEGER,
        protocol TEXT,
        flow_duration REAL,
        fwd_packets INTEGER,
        bwd_packets INTEGER,
        bytes_per_second REAL,
        packets_per_second REAL,
        actual_label TEXT,
        prediction TEXT
            CHECK (prediction IN ('Normal', 'Malicious')),
        confidence REAL
            CHECK (confidence BETWEEN 0 AND 1),

        FOREIGN KEY (session_id)
            REFERENCES capture_sessions(session_id)
    )
""")

# Indexes for efficient queries

cursor.execute("""
    CREATE INDEX IF NOT EXISTS idx_session_flow
    ON network_flows(session_id, flow_id)
""")

cursor.execute("""
    CREATE INDEX IF NOT EXISTS idx_session_prediction
    ON network_flows(session_id, prediction)
""")

conn.commit()
conn.close()

print("Database initialized successfully!")
print(f"Database location: {DB_PATH}")

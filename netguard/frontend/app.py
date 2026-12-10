
from flask import Flask, render_template, jsonify
import sqlite3
from pathlib import Path

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "database" / "netguard.db"


# Database connection

def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


# Dashboard homepage

@app.route("/")
def home():
    return render_template("index.html")


# Retrieve all capture sessions

@app.route("/api/sessions")
def get_sessions():

    conn = get_db_connection()

    sessions = conn.execute("""
        SELECT *
        FROM capture_sessions
        WHERE data_mode = 'live'
        ORDER BY session_id DESC
    """).fetchall()

    conn.close()

    return jsonify([dict(session) for session in sessions])


# Retrieve flows belonging to a specific session

@app.route("/api/flows/<int:session_id>")
def get_flows(session_id):

    conn = get_db_connection()

    flows = conn.execute("""
        SELECT *
        FROM network_flows
        WHERE session_id = ?
        ORDER BY flow_id ASC
    """, (session_id,)).fetchall()

    conn.close()

    return jsonify([dict(flow) for flow in flows])


# Retrieve statistics for a specific session

@app.route("/api/statistics/<int:session_id>")
def get_statistics(session_id):

    conn = get_db_connection()

    stats = conn.execute("""
    SELECT
        COUNT(*) AS total_flows,

        COUNT(CASE
            WHEN prediction = 'Normal'
            THEN 1 END) AS normal_flows,

        COUNT(CASE
            WHEN prediction = 'Malicious'
            THEN 1 END) AS malicious_flows,

        COUNT(CASE
            WHEN prediction IS NULL
            THEN 1 END) AS unclassified_flows

        FROM network_flows
        WHERE session_id = ?
    """, (session_id,)).fetchone()

    conn.close()

    result = dict(stats)

    classified = (
        result["normal_flows"] +
        result["malicious_flows"]
    )

    result["malicious_ratio"] = (
        round(result["malicious_flows"] / classified * 100, 2)
        if classified > 0 else None
    )

    return jsonify(result)


if __name__ == "__main__":
    app.run(debug=True)

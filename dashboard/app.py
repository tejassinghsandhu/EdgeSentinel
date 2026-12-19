
import json
import sqlite3
import psutil
import time
import sys

from pathlib import Path
from datetime import datetime, timezone

from flask import Flask, jsonify, render_template

# --------------------------------------------------
# PROJECT CONFIGURATION
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

DATABASE_PATH = PROJECT_ROOT / "logs" / "edgesentinel.db"
CAPTURE_STATUS_PATH = PROJECT_ROOT / "logs" / "capture_status.json"

# --------------------------------------------------
# FLASK APPLICATION
# --------------------------------------------------

from src.monitoring.resource_monitor import ResourceMonitor

app = Flask(__name__)

resource_monitor = ResourceMonitor()


# --------------------------------------------------
# DATABASE CONNECTION
# --------------------------------------------------

def get_database_connection():

    connection = sqlite3.connect(
        f"file:{DATABASE_PATH}?mode=ro",
        uri=True
    )

    connection.row_factory = sqlite3.Row

    return connection


# --------------------------------------------------
# DASHBOARD HOME
# --------------------------------------------------

@app.route("/")
def dashboard():

    return render_template("index.html")


# --------------------------------------------------
# SYSTEM RESOURCE METRICS
# --------------------------------------------------

@app.route("/api/metrics")
def metrics():

    data = resource_monitor.get_metrics()

    # Actual Raspberry Pi system uptime
    data["uptime_seconds"] = round(
        time.time() - psutil.boot_time(), 2
    )

    return jsonify(data)


# --------------------------------------------------
# ALERT SUMMARY
# --------------------------------------------------

@app.route("/api/summary")
def summary():

    connection = get_database_connection()

    try:

        total = connection.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0]

        severity_counts = connection.execute(
            """
            SELECT severity, COUNT(*) AS count
            FROM events
            GROUP BY severity
            """
        ).fetchall()

        alert_counts = {
            row["severity"]: row["count"]
            for row in severity_counts
        }

        return jsonify({
            "total_alerts": total,
            "high_alerts": alert_counts.get("HIGH", 0),
            "medium_alerts": alert_counts.get("MEDIUM", 0),
            "low_alerts": alert_counts.get("LOW", 0)
        })

    finally:

        connection.close()


# --------------------------------------------------
# RECENT SECURITY EVENTS
# --------------------------------------------------

@app.route("/api/alerts")
def alerts():

    connection = get_database_connection()

    try:

        rows = connection.execute(
            """
            SELECT
                id,
                timestamp,
                source_ip,
                destination_ip,
                protocol,
                alert_type,
                severity,
                hybrid_score,
                description
            FROM events
            ORDER BY id DESC
            LIMIT 20
            """
        ).fetchall()

        return jsonify([
            dict(row) for row in rows
        ])

    finally:

        connection.close()


# --------------------------------------------------
# LIVE PACKET CAPTURE STATUS
# --------------------------------------------------

@app.route("/api/capture")
def capture_status():

    if not CAPTURE_STATUS_PATH.exists():

        return jsonify({
            "capture_running": False,
            "message": "Capture status unavailable"
        })

    try:

        with open(CAPTURE_STATUS_PATH, "r") as file:
            data = json.load(file)

        updated_at = datetime.fromisoformat(
            data["updated_at"]
        )

        age = (
            datetime.now(timezone.utc) - updated_at
        ).total_seconds()

        # Detect stale status files.
        # Capture should update this file every second.
        data["capture_running"] = (
            data["capture_running"] and age <= 5
        )

        data["status_age_seconds"] = round(age, 2)

        return jsonify(data)

    except (OSError, ValueError, KeyError, TypeError):

        return jsonify({
            "capture_running": False,
            "message": "Invalid capture status"
        }), 500


# --------------------------------------------------
# APPLICATION ENTRY POINT
# --------------------------------------------------

if __name__ == "__main__":

    print("=" * 50)
    print("       EDGESENTINEL DASHBOARD")
    print("=" * 50)

    print("Database:", DATABASE_PATH)
    print("Capture status:", CAPTURE_STATUS_PATH)
    print("Dashboard: http://192.168.137.2:5000")

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False,
        threaded=True
    )

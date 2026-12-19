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
WIRELESS_CAPTURE_STATUS_PATH = PROJECT_ROOT / "logs" / "wireless_capture_status.json"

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
# LIVE WIRELESS CAPTURE STATUS
# --------------------------------------------------

@app.route("/api/wireless/status")
def wireless_capture_status():
    if not WIRELESS_CAPTURE_STATUS_PATH.exists():
        return jsonify({
            "capture_running": False,
            "message": "Wireless capture status unavailable"
        })

    try:
        with open(WIRELESS_CAPTURE_STATUS_PATH, "r", encoding="utf-8") as file:
            data = json.load(file)

        updated_at = datetime.fromisoformat(data["updated_at"])
        if updated_at.tzinfo is None:
            updated_at = updated_at.replace(tzinfo=timezone.utc)

        age = (datetime.now(timezone.utc) - updated_at).total_seconds()
        data["capture_running"] = (
            bool(data.get("capture_running")) and 0 <= age <= 5
        )
        data["status_age_seconds"] = round(max(age, 0), 2)
        return jsonify(data)

    except (OSError, ValueError, KeyError, TypeError):
        return jsonify({
            "capture_running": False,
            "message": "Invalid wireless capture status"
        }), 500

# --------------------------------------------------
# WIRELESS MONITORING API
# --------------------------------------------------

@app.route("/api/wireless/summary")
def wireless_summary():

    connection = get_database_connection()

    try:

        total = connection.execute(
            """
            SELECT COALESCE(SUM(frame_count), 0)
            FROM wireless_observations
            """
        ).fetchone()[0]

        categories = connection.execute(
            """
            SELECT
                frame_category,
                SUM(frame_count) AS count
            FROM wireless_observations
            GROUP BY frame_category
            """
        ).fetchall()

        category_counts = {
            row["frame_category"]: row["count"]
            for row in categories
        }

        frequencies = connection.execute(
            """
            SELECT
                frequency_mhz,
                SUM(frame_count) AS count
            FROM wireless_observations
            GROUP BY frequency_mhz
            ORDER BY count DESC
            """
        ).fetchall()

        latest = connection.execute(
            """
            SELECT MAX(window_start)
            FROM wireless_observations
            """
        ).fetchone()[0]

        return jsonify({
            "total_frames": total,
            "management_frames": category_counts.get(
                "MANAGEMENT", 0
            ),
            "control_frames": category_counts.get(
                "CONTROL", 0
            ),
            "data_frames": category_counts.get(
                "DATA", 0
            ),
            "frequencies": [
                dict(row) for row in frequencies
            ],
            "latest_observation": latest
        })

    finally:

        connection.close()


@app.route("/api/wireless/access-points")
def wireless_access_points():

    connection = get_database_connection()

    try:

        rows = connection.execute(
            """
            SELECT
                bssid,
                ssid,
                SUM(frame_count) AS observed_frames,
                ROUND(
                    SUM(
                        CASE
                            WHEN avg_rssi IS NOT NULL
                            THEN avg_rssi * frame_count
                            ELSE 0
                        END
                    ) /
                    NULLIF(
                        SUM(
                            CASE
                                WHEN avg_rssi IS NOT NULL
                                THEN frame_count
                                ELSE 0
                            END
                        ),
                        0
                    ),
                    2
                ) AS avg_rssi,
                MIN(min_rssi) AS min_rssi,
                MAX(max_rssi) AS max_rssi
            FROM wireless_observations
            WHERE bssid != ''
            GROUP BY bssid, ssid
            ORDER BY observed_frames DESC
            LIMIT 50
            """
        ).fetchall()

        return jsonify([
            dict(row) for row in rows
        ])

    finally:

        connection.close()


@app.route("/api/wireless/history")
def wireless_history():

    connection = get_database_connection()

    try:

        rows = connection.execute(
            """
            SELECT
                window_start,
                frequency_mhz,
                frame_category,
                subtype,
                bssid,
                ssid,
                frame_count,
                avg_rssi,
                min_rssi,
                max_rssi
            FROM wireless_observations
            ORDER BY window_start DESC
            LIMIT 100
            """
        ).fetchall()

        return jsonify([
            dict(row) for row in rows
        ])

    finally:

        connection.close()

# --------------------------------------------------
# APPLICATION ENTRY POINT
# --------------------------------------------------

if __name__ == "__main__":

    print("=" * 50)
    print("       EDGESENTINEL DASHBOARD")
    print("=" * 50)

    print("Database:", DATABASE_PATH)
    print("Wired capture status:", CAPTURE_STATUS_PATH)
    print("Wireless capture status:", WIRELESS_CAPTURE_STATUS_PATH)
    print("Dashboard: http://192.168.137.2:5000")

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False,
        threaded=True
    )

import sqlite3
from pathlib import Path
from datetime import datetime


class EventStore:

    def __init__(self, db_path="logs/edgesentinel.db"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

        self.connection = sqlite3.connect(
            self.db_path,
            check_same_thread=False
        )

        self.create_table()

    def create_table(self):
        query = """
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            source_ip TEXT,
            destination_ip TEXT,
            protocol TEXT,
            alert_type TEXT,
            severity TEXT,
            rule_score REAL,
            anomaly_score REAL,
            hybrid_score REAL,
            description TEXT
        )
        """

        self.connection.execute(query)
        self.connection.commit()

    def save_event(self, event):
        query = """
        INSERT INTO events (
            timestamp, source_ip, destination_ip,
            protocol, alert_type, severity,
            rule_score, anomaly_score, hybrid_score,
            description
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """

        values = (
            datetime.now().isoformat(),
            event.get("source_ip"),
            event.get("destination_ip"),
            event.get("protocol"),
            event.get("alert_type"),
            event.get("severity"),
            event.get("rule_score", 0.0),
            event.get("anomaly_score", 0.0),
            event.get("hybrid_score", 0.0),
            event.get("description")
        )

        self.connection.execute(query, values)
        self.connection.commit()

    def get_recent_events(self, limit=20):
        cursor = self.connection.execute(
            """
            SELECT * FROM events
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,)
        )

        return cursor.fetchall()

    def close(self):
        self.connection.close()

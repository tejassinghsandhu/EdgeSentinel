import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.storage.event_store import EventStore


store = EventStore("logs/test_edgesentinel.db")

test_event = {
    "source_ip": "192.168.137.1",
    "destination_ip": "192.168.137.2",
    "protocol": "TCP",
    "alert_type": "SYN_HEAVY_ACTIVITY",
    "severity": "HIGH",
    "rule_score": 1.0,
    "anomaly_score": 0.85,
    "hybrid_score": 0.94,
    "description": "Test intrusion detection event"
}

store.save_event(test_event)

events = store.get_recent_events()

assert len(events) > 0
assert events[0][2] == test_event["source_ip"]

print("SQLite Event Storage Test: PASSED")
print("Stored event:", events[0])

store.close()

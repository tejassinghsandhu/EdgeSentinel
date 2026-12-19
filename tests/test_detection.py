
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.detection.rule_engine import RuleBasedDetector

detector = RuleBasedDetector(
    syn_threshold=0.70,
    rst_threshold=0.30,
    port_scan_threshold=10,
    time_window=10
)

# Test 1: SYN-heavy activity
syn_features = {
    "total_packets": 10,
    "syn_count": 8,
    "syn_ratio": 0.8,
    "rst_count": 0
}

alerts = detector.detect(
    syn_features, "192.168.137.1", 80, "TCP"
)

assert any(a["type"] == "SYN_HEAVY_ACTIVITY" for a in alerts)
print("SYN Detection Test: PASSED")


# Test 2: Excessive TCP resets
rst_features = {
    "total_packets": 10,
    "syn_count": 0,
    "syn_ratio": 0,
    "rst_count": 5
}

alerts = detector.detect(
    rst_features, "192.168.137.1", 80, "TCP"
)

assert any(a["type"] == "EXCESSIVE_RESETS" for a in alerts)
print("RST Detection Test: PASSED")


# Test 3: Port scanning
normal_features = {
    "total_packets": 1,
    "syn_count": 1,
    "syn_ratio": 1.0,
    "rst_count": 0
}

alerts = []

for port in range(20, 31):
    alerts.extend(
        detector.detect(
            normal_features,
            "192.168.137.1",
            port,
            "TCP"
        )
    )

assert any(a["type"] == "PORT_SCAN" for a in alerts)
print("Port Scan Detection Test: PASSED")


print("\nAll Rule-Based Detection Tests Passed!")

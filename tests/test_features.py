
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.feature_extraction.features import extract_flow_features

sample_flow = {
    "duration": 2.0,
    "packets": 10,
    "bytes": 1000,
    "syn_count": 3,
    "rst_count": 1
}

features = extract_flow_features(sample_flow)

assert features["total_packets"] == 10
assert features["total_bytes"] == 1000
assert features["average_packet_size"] == 100
assert features["packet_rate"] == 5
assert features["syn_ratio"] == 0.3
assert features["rst_count"] == 1

print("Feature Extraction Test: PASSED")

for name, value in features.items():
    print(f"{name}: {value:.4f}")

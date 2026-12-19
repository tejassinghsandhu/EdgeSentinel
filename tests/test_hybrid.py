
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.detection.anomaly_detector import StatisticalAnomalyDetector
from src.detection.hybrid_engine import HybridDetectionEngine


baseline = {
    "packet_rate": 10.0,
    "byte_rate": 1000.0,
    "syn_ratio": 0.1
}

mad = {
    "packet_rate": 2.0,
    "byte_rate": 100.0,
    "syn_ratio": 0.05
}

anomaly_detector = StatisticalAnomalyDetector(
    baseline,
    mad
)

engine = HybridDetectionEngine(
    anomaly_detector,
    alpha=0.6,
    threshold=0.35
)

# Test 1: Normal traffic
normal_features = {
    "packet_rate": 11.0,
    "byte_rate": 1050.0,
    "syn_ratio": 0.12
}

result = engine.evaluate(normal_features, [])

assert result["is_suspicious"] is False

print("Normal Traffic Test: PASSED")


# Test 2: Statistical anomaly
suspicious_features = {
    "packet_rate": 100.0,
    "byte_rate": 10000.0,
    "syn_ratio": 0.9
}

result = engine.evaluate(suspicious_features, [])

assert result["is_suspicious"] is True

print("Anomaly Detection Integration Test: PASSED")


# Test 3: High severity rule override
result = engine.evaluate(
    normal_features,
    [{
        "type": "PORT_SCAN",
        "severity": "HIGH",
        "source": "192.168.137.1"
    }]
)

assert result["is_suspicious"] is True

print("High Severity Rule Override Test: PASSED")

print("\nAll Hybrid Detection Tests Passed!")

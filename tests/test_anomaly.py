
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.detection.anomaly_detector import StatisticalAnomalyDetector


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

detector = StatisticalAnomalyDetector(
    baseline=baseline,
    mad=mad,
    k=3.0
)

normal_sample = {
    "packet_rate": 11.0,
    "byte_rate": 1050.0,
    "syn_ratio": 0.12
}

suspicious_sample = {
    "packet_rate": 100.0,
    "byte_rate": 10000.0,
    "syn_ratio": 0.9
}

normal_result = detector.detect(normal_sample)
suspicious_result = detector.detect(suspicious_sample)

print("Normal anomaly score:",
      round(normal_result["anomaly_score"], 4))

print("Suspicious anomaly score:",
      round(suspicious_result["anomaly_score"], 4))

assert suspicious_result["anomaly_score"] > normal_result["anomaly_score"]

print("Anomaly Detection Test: PASSED")

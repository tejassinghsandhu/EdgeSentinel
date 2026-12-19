
import json
from pathlib import Path

from src.flow_manager.flow_manager import FlowManager
from src.feature_extraction.features import extract_flow_features
from src.detection.rule_engine import RuleBasedDetector
from src.detection.anomaly_detector import StatisticalAnomalyDetector
from src.detection.hybrid_engine import HybridDetectionEngine
from src.storage.event_store import EventStore


class EdgeSentinelPipeline:

    def __init__(self):

        self.flow_manager = FlowManager(
            idle_timeout=5,
            max_flows=2000
        )

        self.rule_detector = RuleBasedDetector()

        # Load calibrated TCP baseline.
        baseline_path = (
            Path(__file__).resolve().parents[2]
            / "config"
            / "tcp_baseline.json"
        )

        with open(baseline_path, "r") as file:
            calibration = json.load(file)

        if calibration["protocol"] != "TCP":
            raise ValueError("Expected a TCP calibration baseline")

        baseline = {
            name: values["median"]
            for name, values in calibration["features"].items()
        }

        mad = {
            name: values["mad"]
            for name, values in calibration["features"].items()
        }

        if not all(value > 0 for value in mad.values()):
            raise ValueError("All baseline MAD values must be positive")

        self.anomaly_detector = StatisticalAnomalyDetector(
            baseline,
            mad,
            k=3.0
        )

        # TCP uses the calibrated statistical detector.
        self.hybrid_engine = HybridDetectionEngine(
            self.anomaly_detector,
            alpha=0.6,
            threshold=0.35
        )

        # Other protocols currently have no calibrated statistical baseline.
        empty_detector = StatisticalAnomalyDetector({}, {}, k=3.0)

        self.non_tcp_hybrid_engine = HybridDetectionEngine(
            empty_detector,
            alpha=0.6,
            threshold=0.35
        )

        self.event_store = EventStore()

        self.processed_flows = 0
        self.generated_alerts = 0

    def process_packet(
        self, packet, src, dst, sport, dport, protocol
    ):

        self.flow_manager.update(
            packet, src, dst, sport, dport, protocol
        )

    def process_expired_flows(self):

        expired_flows = self.flow_manager.expire_flows()

        for flow in expired_flows:
            self.process_flow(flow)

    def process_flow(self, flow):

        features = extract_flow_features(flow)

        dst_port = flow.get("destination_port")

        if flow["protocol"] in ("TCP", "UDP") and dst_port is not None:

            alerts = self.rule_detector.detect(
                features,
                flow["source_ip"],
                dst_port,
                flow["protocol"]
            )

        else:
            alerts = []

        if flow["protocol"] == "TCP":
            engine = self.hybrid_engine
        else:
            engine = self.non_tcp_hybrid_engine

        result = engine.evaluate(
            features,
            alerts
        )

        self.processed_flows += 1

        if result["is_suspicious"]:

            self.generated_alerts += 1

            if alerts:

                for alert in alerts:

                    event = {
                        "source_ip": flow["source_ip"],
                        "destination_ip": flow["destination_ip"],
                        "protocol": flow["protocol"],
                        "alert_type": alert["type"],
                        "severity": alert["severity"],
                        "rule_score": result["rule_score"],
                        "anomaly_score": result["anomaly_score"],
                        "hybrid_score": result["hybrid_score"],
                        "description": alert["description"]
                    }

                    self.event_store.save_event(event)

            else:

                event = {
                    "source_ip": flow["source_ip"],
                    "destination_ip": flow["destination_ip"],
                    "protocol": flow["protocol"],
                    "alert_type": "STATISTICAL_ANOMALY",
                    "severity": "MEDIUM",
                    "rule_score": result["rule_score"],
                    "anomaly_score": result["anomaly_score"],
                    "hybrid_score": result["hybrid_score"],
                    "description": "Unusual network flow detected statistically"
                }

                self.event_store.save_event(event)

        return result

    def close(self):

        # Process all remaining flows before closing.
        remaining_flows = self.flow_manager.expire_flows(force=True)

        for flow in remaining_flows:
            self.process_flow(flow)

        self.event_store.close()


class HybridDetectionEngine:

    def __init__(
        self,
        anomaly_detector,
        alpha=0.6,
        threshold=0.35
    ):
        self.anomaly_detector = anomaly_detector
        self.alpha = alpha
        self.threshold = threshold

    def evaluate(
        self,
        features,
        rule_alerts
    ):

        anomaly_result = self.anomaly_detector.detect(features)

        anomaly_score = anomaly_result["anomaly_score"]

        # Convert rule alerts into a bounded score.
        rule_score = 0.0

        if rule_alerts:
            rule_score = max(
                0.5 if alert["severity"] == "MEDIUM" else 1.0
                for alert in rule_alerts
            )

        hybrid_score = (
            self.alpha * rule_score
            + (1 - self.alpha) * anomaly_score
        )

        high_severity_rule = any(
            alert["severity"] == "HIGH"
            for alert in rule_alerts
        )

        is_suspicious = (
            hybrid_score >= self.threshold
            or high_severity_rule
        )

        return {
            "rule_score": rule_score,
            "anomaly_score": anomaly_score,
            "hybrid_score": hybrid_score,
            "is_suspicious": is_suspicious,
            "rule_alerts": rule_alerts,
            "feature_scores": anomaly_result["feature_scores"]
        }

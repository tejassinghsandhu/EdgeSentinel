
class StatisticalAnomalyDetector:

    def __init__(self, baseline, mad, k=3.0):
        self.baseline = baseline
        self.mad = mad
        self.k = k
        self.epsilon = 1e-8

    def detect(self, features):

        scores = {}
        total_score = 0.0
        feature_count = 0

        for name, value in features.items():

            if name not in self.baseline:
                continue

            median = self.baseline[name]
            mad_value = self.mad[name]

            robust_z = (
                0.6745 * (value - median)
                / (mad_value + self.epsilon)
            )

            normalized_score = min(
                abs(robust_z) / self.k,
                1.0
            )

            scores[name] = normalized_score
            total_score += normalized_score
            feature_count += 1

        anomaly_score = (
            total_score / feature_count
            if feature_count else 0.0
        )

        return {
            "anomaly_score": anomaly_score,
            "feature_scores": scores
        }

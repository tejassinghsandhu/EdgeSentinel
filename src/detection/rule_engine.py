
from collections import defaultdict, deque
import time


class RuleBasedDetector:

    def __init__(
        self,
        syn_threshold=0.70,
        rst_threshold=0.30,
        port_scan_threshold=10,
        time_window=10,
        max_sources=500
    ):
        self.syn_threshold = syn_threshold
        self.rst_threshold = rst_threshold
        self.port_scan_threshold = port_scan_threshold
        self.time_window = time_window
        self.max_sources = max_sources

        # Source IP -> recent (timestamp, destination port) events
        self.port_history = defaultdict(deque)

    def detect(self, features, src_ip, dst_port, protocol):
        alerts = []
        now = time.time()

        packets = max(features["total_packets"], 1)

        # Rule 1: SYN-heavy activity
        if (
            protocol == "TCP"
            and features["syn_ratio"] >= self.syn_threshold
            and features["syn_count"] >= 5
        ):
            alerts.append({
                "type": "SYN_HEAVY_ACTIVITY",
                "severity": "HIGH",
                "source": src_ip,
                "description": "Unusually high TCP SYN activity"
            })

        # Rule 2: Excessive TCP resets
        rst_ratio = features["rst_count"] / packets

        if (
            protocol == "TCP"
            and rst_ratio >= self.rst_threshold
            and features["rst_count"] >= 3
        ):
            alerts.append({
                "type": "EXCESSIVE_RESETS",
                "severity": "MEDIUM",
                "source": src_ip,
                "description": "Unusually high TCP reset activity"
            })

        # Rule 3: Port scanning behaviour
        if protocol in ("TCP", "UDP"):
            if (
                src_ip not in self.port_history
                and len(self.port_history) >= self.max_sources
            ):
                oldest_source = min(
                    self.port_history,
                    key=lambda ip: (
                        self.port_history[ip][-1][0]
                        if self.port_history[ip] else 0
                    )
                )
                del self.port_history[oldest_source]

            history = self.port_history[src_ip]
            history.append((now, int(dst_port)))

            while history and now - history[0][0] > self.time_window:
                history.popleft()

            unique_ports = len({port for _, port in history})

            if unique_ports >= self.port_scan_threshold:
                alerts.append({
                    "type": "PORT_SCAN",
                    "severity": "HIGH",
                    "source": src_ip,
                    "description": (
                        f"Contacted {unique_ports} distinct "
                        f"destination ports within "
                        f"{self.time_window} seconds"
                    )
                })

        return alerts

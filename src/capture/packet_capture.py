
import sys
import signal
import threading
import json
import os

from pathlib import Path
from datetime import datetime, timezone

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from scapy.all import sniff, IP, TCP, UDP
from src.detection.pipeline import EdgeSentinelPipeline


class EdgeSentinelCapture:

    def __init__(self, interface):
        self.interface = interface
        self.pipeline = EdgeSentinelPipeline()
        self.packet_count = 0
        self.stop_event = threading.Event()

        self.status_path = PROJECT_ROOT / "logs" / "capture_status.json"
        self.started_at = datetime.now(timezone.utc).isoformat()

    def write_status(self, running):

        status = {
            "capture_running": running,
            "interface": self.interface,
            "pid": os.getpid(),
            "packets_captured": self.packet_count,
            "flows_processed": self.pipeline.processed_flows,
            "alerts_generated": self.pipeline.generated_alerts,
            "started_at": self.started_at,
            "updated_at": datetime.now(timezone.utc).isoformat()
        }

        try:
            self.status_path.parent.mkdir(
                parents=True,
                exist_ok=True
            )

            temporary_path = self.status_path.with_suffix(".tmp")

            temporary_path.write_text(
                json.dumps(status, indent=4)
            )

            temporary_path.replace(self.status_path)

        except OSError as error:
            print("\nStatus update failed:", error)

    def handle_signal(self, signum, frame):
        print("\nShutdown signal received. Stopping capture...")
        self.stop_event.set()

    def process_packet(self, packet):

        if IP not in packet:
            return

        ip = packet[IP]
        protocol = "OTHER"
        sport = None
        dport = None

        if TCP in packet:
            protocol = "TCP"
            sport = int(packet[TCP].sport)
            dport = int(packet[TCP].dport)

        elif UDP in packet:
            protocol = "UDP"
            sport = int(packet[UDP].sport)
            dport = int(packet[UDP].dport)

        self.pipeline.process_packet(
            packet, ip.src, ip.dst, sport, dport, protocol
        )

        self.packet_count += 1

    def start(self):

        signal.signal(signal.SIGINT, self.handle_signal)
        signal.signal(signal.SIGTERM, self.handle_signal)

        print("=" * 55)
        print("       EDGESENTINEL NETWORK MONITOR")
        print("=" * 55)
        print("Interface:", self.interface)
        print("Capture started. Press Ctrl+C to stop.")
        print()

        self.write_status(running=True)

        try:

            while not self.stop_event.is_set():

                sniff(
                    iface=self.interface,
                    filter="ip",
                    prn=self.process_packet,
                    store=False,
                    timeout=1
                )

                self.pipeline.process_expired_flows()

                self.write_status(running=True)

                print(
                    f"\rPackets captured: {self.packet_count} | "
                    f"Flows processed: {self.pipeline.processed_flows} | "
                    f"Alerts: {self.pipeline.generated_alerts}",
                    end="",
                    flush=True
                )

        finally:

            print("\n\nStopping EdgeSentinel...")

            self.pipeline.close()

            self.write_status(running=False)

            print("Total packets:", self.packet_count)
            print("Processed flows:", self.pipeline.processed_flows)
            print("Generated alerts:", self.pipeline.generated_alerts)
            print("EdgeSentinel stopped.")


if __name__ == "__main__":

    capture = EdgeSentinelCapture("eth0")
    capture.start()

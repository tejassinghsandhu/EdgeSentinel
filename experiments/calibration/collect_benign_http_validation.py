
import sys
import csv
import time
import signal
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from scapy.all import sniff, IP, TCP, UDP
from src.flow_manager.flow_manager import FlowManager
from src.feature_extraction.features import extract_flow_features


OUTPUT_FILE = PROJECT_ROOT / "experiments/calibration/benign_flows_http_validation.csv"
INTERFACE = "eth0"
IDLE_TIMEOUT = 5

running = True


def stop_collection(signum, frame):
    global running
    print("\nStopping benign traffic collection...")
    running = False


def process_packet(packet, flow_manager):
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

    flow_manager.update(
        packet, ip.src, ip.dst, sport, dport, protocol
    )


def main():
    global running

    signal.signal(signal.SIGINT, stop_collection)
    signal.signal(signal.SIGTERM, stop_collection)

    flow_manager = FlowManager(
        idle_timeout=IDLE_TIMEOUT,
        max_flows=2000
    )

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    fields = [
        "flow_duration",
        "total_packets",
        "total_bytes",
        "average_packet_size",
        "packet_rate",
        "byte_rate",
        "syn_count",
        "syn_ratio",
        "rst_count",
        "unique_destination_ports",
        "mean_inter_arrival_time",
        "protocol"
    ]

    count = 0

    with open(OUTPUT_FILE, "w", newline="") as file:

        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()

        print("=" * 55)
        print("       BENIGN TRAFFIC CALIBRATION")
        print("=" * 55)
        print("Interface:", INTERFACE)
        print("Output:", OUTPUT_FILE)
        print("Press Ctrl+C to stop.")
        print("Generate ordinary network traffic during collection.\n")

        try:
            while running:

                sniff(
                    iface=INTERFACE,
                    filter="tcp and host 192.168.137.1 and host 192.168.137.2 and port 5000",
                    prn=lambda p: process_packet(p, flow_manager),
                    store=False,
                    timeout=1
                )

                expired = flow_manager.expire_flows()

                for flow in expired:

                    features = extract_flow_features(flow)
                    features["protocol"] = flow["protocol"]

                    writer.writerow(features)
                    count += 1

                file.flush()

                print(
                    f"\rCompleted benign flows: {count}",
                    end="",
                    flush=True
                )

        finally:

            remaining = flow_manager.expire_flows(force=True)

            for flow in remaining:
                features = extract_flow_features(flow)
                features["protocol"] = flow["protocol"]
                writer.writerow(features)
                count += 1

            file.flush()

            print("\nCollection complete.")
            print("Total benign flows:", count)
            print("Saved to:", OUTPUT_FILE)


if __name__ == "__main__":
    main()

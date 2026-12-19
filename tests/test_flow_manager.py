import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scapy.all import IP, TCP
from src.flow_manager.flow_manager import FlowManager

manager = FlowManager(idle_timeout=30)

packet1 = IP(src="192.168.137.1",
             dst="192.168.137.2") / TCP(
                 sport=50000, dport=80, flags="S"
             )

packet2 = IP(src="192.168.137.2",
             dst="192.168.137.1") / TCP(
                 sport=80, dport=50000, flags="SA"
             )

manager.update(
    packet1, "192.168.137.1", "192.168.137.2",
    50000, 80, "TCP"
)

manager.update(
    packet2, "192.168.137.2", "192.168.137.1",
    80, 50000, "TCP"
)

assert len(manager.flows) == 1

flow = next(iter(manager.flows.values()))

assert flow["packets"] == 2
assert flow["syn_count"] == 1

print("Flow Manager Test: PASSED")
print("Bidirectional packets aggregated:", flow["packets"])
print("Total bytes:", flow["bytes"])
print("SYN packets:", flow["syn_count"])


import time


class FlowManager:

    def __init__(self, idle_timeout=30, max_flows=2000):
        self.flows = {}
        self.idle_timeout = idle_timeout
        self.max_flows = max_flows
        self.dropped_flows = 0

    def update(self, packet, src, dst, sport, dport, protocol):

        endpoint_a = (src, sport)
        endpoint_b = (dst, dport)

        if endpoint_a <= endpoint_b:
            key = (endpoint_a, endpoint_b, protocol)
        else:
            key = (endpoint_b, endpoint_a, protocol)

        now = time.time()

        if key not in self.flows:

            if len(self.flows) >= self.max_flows:
                oldest_key = min(
                    self.flows,
                    key=lambda k: self.flows[k]["last_seen"]
                )

                del self.flows[oldest_key]
                self.dropped_flows += 1

            self.flows[key] = {
                "start_time": now,
                "last_seen": now,
                "last_packet_time": now,
                "packets": 0,
                "bytes": 0,
                "syn_count": 0,
                "rst_count": 0,
                "rst_forward_count": 0,
                "rst_reverse_count": 0,
                "protocol": protocol,
                "destination_ports": set(),
                "inter_arrival_sum": 0.0,
                "first_source_ip": src,
                "first_destination_ip": dst,
                "first_source_port": sport,
                "first_destination_port": dport
            }

        flow = self.flows[key]

        if flow["packets"] > 0:
            flow["inter_arrival_sum"] += (
                now - flow["last_packet_time"]
            )

        flow["last_packet_time"] = now
        flow["last_seen"] = now
        flow["packets"] += 1
        flow["bytes"] += len(packet)

        if (
            src == flow["first_source_ip"]
            and dst == flow["first_destination_ip"]
            and dport is not None
        ):
            flow["destination_ports"].add(int(dport))

        if protocol == "TCP" and packet.haslayer("TCP"):
            flags = int(packet["TCP"].flags)

            if (flags & 0x02) and not (flags & 0x10):
                flow["syn_count"] += 1

            if flags & 0x04:

                if (
                    src == flow["first_source_ip"]
                    and sport == flow["first_source_port"]
                    and dst == flow["first_destination_ip"]
                    and dport == flow["first_destination_port"]
                ):
                    flow["rst_forward_count"] += 1
                    flow["rst_count"] += 1

                else:
                    flow["rst_reverse_count"] += 1

        return key

    def expire_flows(self, force=False):

        now = time.time()
        expired = []

        for key, flow in list(self.flows.items()):

            if force or now - flow["last_seen"] >= self.idle_timeout:

                duration = max(
                    flow["last_seen"] - flow["start_time"],
                    0.0
                )

                packet_count = flow["packets"]

                mean_iat = (
                    flow["inter_arrival_sum"] / (packet_count - 1)
                    if packet_count > 1 else 0.0
                )

                expired.append({
                    "flow": key,
                    "duration": duration,
                    "packets": packet_count,
                    "bytes": flow["bytes"],
                    "syn_count": flow["syn_count"],
                    "rst_count": flow["rst_count"],
                    "rst_forward_count": flow["rst_forward_count"],
                    "rst_reverse_count": flow["rst_reverse_count"],
                    "protocol": flow["protocol"],
                    "unique_destination_ports": len(
                        flow["destination_ports"]
                    ),
                    "mean_inter_arrival_time": mean_iat,
                    "source_ip": flow["first_source_ip"],
                    "destination_ip": flow["first_destination_ip"],
                    "destination_port": flow["first_destination_port"]
                })

                del self.flows[key]

        return expired

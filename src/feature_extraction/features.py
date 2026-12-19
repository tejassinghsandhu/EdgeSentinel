
def extract_flow_features(flow):
    observed_duration = max(float(flow["duration"]), 0.0)
    rate_duration = max(observed_duration, 1.0)
    packets = max(int(flow["packets"]), 1)
    total_bytes = int(flow["bytes"])

    syn_count = int(flow["syn_count"])
    rst_count = int(flow["rst_count"])

    mean_iat = float(
        flow.get("mean_inter_arrival_time", 0.0)
    )

    unique_ports = int(
        flow.get("unique_destination_ports", 0)
    )

    features = {
        "flow_duration": observed_duration,
        "total_packets": packets,
        "total_bytes": total_bytes,
        "average_packet_size": total_bytes / packets,
        "packet_rate": packets / rate_duration,
        "byte_rate": total_bytes / rate_duration,
        "syn_count": syn_count,
        "syn_ratio": syn_count / packets,
        "rst_count": rst_count,
        "unique_destination_ports": unique_ports,
        "mean_inter_arrival_time": mean_iat
    }

    return features

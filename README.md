# EdgeSentinel

**A Resource-Aware Hybrid Network Intrusion Detection System for Raspberry Pi**

EdgeSentinel is a lightweight, software-based Network Intrusion Detection System (NIDS) designed for resource-constrained edge devices. It combines rule-based detection with robust statistical anomaly detection to identify potentially suspicious network activity.

Implemented and evaluated on a Raspberry Pi 3 Model B with 1 GB RAM.

## Features

- Live packet capture using Scapy.
- Bidirectional network flow tracking.
- Network traffic feature extraction.
- Rule-based detection of SYN-heavy activity, excessive TCP resets, and port scans.
- Robust statistical anomaly detection using Median Absolute Deviation (MAD).
- Hybrid detection engine.
- SQLite event storage.
- Flask monitoring dashboard.
- CPU and memory monitoring.
- Controlled benign traffic calibration and validation.

## Architecture

```text
Network Traffic
      |
      v
Packet Capture (Scapy)
      |
      v
Flow Manager
      |
      v
Feature Extraction
      |
  +---+---+
  |       |
Rules   Anomaly
  |       |
  +---+---+
      |
      v
Hybrid Detection Engine
      |
      v
SQLite Event Store
      |
      v
Flask Dashboard
```

## Detection Methodology

### Rule-Based Detection

- SYN-heavy activity.
- Excessive TCP reset activity.
- Port scanning behaviour.

### Statistical Anomaly Detection

Uses robust deviation based on the median and Median Absolute Deviation:

\[
z_r = \frac{0.6745(x-\text{median})}{MAD+\epsilon}
\]

### Hybrid Detection

\[
S = 0.6R + 0.4A
\]

Where R is the rule score and A is the anomaly score. High-severity rule detections receive priority.

## Technology Stack

- Python
- Scapy
- Flask
- SQLite
- psutil
- Raspberry Pi OS

## Project Structure

```text
EdgeSentinel/
├── config/
├── dashboard/
├── experiments/
│   └── calibration/
├── src/
│   ├── capture/
│   ├── detection/
│   ├── feature_extraction/
│   ├── flow_manager/
│   ├── monitoring/
│   └── storage/
├── tests/
├── logs/
├── .gitignore
└── README.md
```

## Installation

```bash
git clone https://github.com/tejassinghsandhu/EdgeSentinel.git
cd EdgeSentinel

python3 -m venv .venv
source .venv/bin/activate

pip install scapy flask psutil
```

## Running EdgeSentinel

Start the dashboard:

```bash
python dashboard/app.py
```

Start packet capture in another terminal:

```bash
sudo -E .venv/bin/python src/capture/packet_capture.py
```

Open:

`http://<RASPBERRY_PI_IP>:5000`

Packet capture requires appropriate network-interface permissions.

## Testing

Run the regression tests individually:

```bash
python tests/test_flow_manager.py
python tests/test_features.py
python tests/test_detection.py
python tests/test_anomaly.py
python tests/test_hybrid.py
python tests/test_event_store.py
```

## Experimental Evaluation

The project includes controlled benign TCP/HTTP traffic collection and independent validation datasets.

The independent benign HTTP validation experiment evaluated 215 TCP flows, with an observed alert-candidate rate of approximately 0.93% under the configured statistical threshold.

This is a dataset-specific observation, not a formally established general false-positive rate.

## Hardware Platform

- Raspberry Pi 3 Model B
- 1 GB RAM
- Raspberry Pi OS
- No additional sensors or hardware modules required.

## Project Status

Core implementation and regression testing completed. Experimental calibration and independent benign traffic validation datasets are available.

## Author

**Tejas Singh Sandhu**

GitHub: [@tejassinghsandhu](https://github.com/tejassinghsandhu)

---

For educational, research, and authorized network monitoring purposes.

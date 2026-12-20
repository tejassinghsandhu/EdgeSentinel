<div align="center">

# 🛡️ EdgeSentinel

### Resource-Aware Hybrid Network Intrusion Detection & Passive Wireless Monitoring for Edge Devices

**Lightweight • Adaptive • Dual-Pipeline • Research-Driven**

A software-defined Network Intrusion Detection System (NIDS) and passive 802.11 wireless monitor combining rule-based detection, robust statistical anomaly detection, and dual-band Wi-Fi telemetry—designed and evaluated on a **Raspberry Pi 3 Model B** with an **ALFA Network AWUS036ACM** AC1200 USB Wi-Fi adapter.

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.13-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.13" />
  <img src="https://img.shields.io/badge/Platform-Raspberry%20Pi%203-C51A4A?style=for-the-badge&logo=raspberrypi&logoColor=white" alt="Raspberry Pi 3" />
  <img src="https://img.shields.io/badge/Wireless-ALFA%20AWUS036ACM-0D9488?style=for-the-badge&logo=wifi&logoColor=white" alt="ALFA AWUS036ACM" />
  <img src="https://img.shields.io/badge/Detection-Hybrid%20NIDS-16A34A?style=for-the-badge" alt="Hybrid Detection" />
  <img src="https://img.shields.io/badge/Packet%20Analysis-Scapy-F97316?style=for-the-badge" alt="Scapy" />
  <img src="https://img.shields.io/badge/Dashboard-Flask-1E293B?style=for-the-badge&logo=flask&logoColor=white" alt="Flask" />
  <img src="https://img.shields.io/badge/Database-SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white" alt="SQLite" />
</p>

[Overview](#-overview) • [Architecture](#️-system-architecture) • [Detection](#-detection-methodology) • [Wireless Monitoring](#-wireless-monitoring-integration) • [Evaluation](#-experimental-evaluation) • [Setup](#-installation) • [Running](#-running-edgesentinel)

</div>

---

## 🔍 Overview

**EdgeSentinel** is a lightweight, dual-pipeline network security and wireless monitoring platform built for resource-constrained edge hardware.

Traditional intrusion detection systems require heavy compute resources, making them impractical for low-cost edge devices. EdgeSentinel addresses this with two independent, low-overhead pipelines backed by a shared **SQLite** store and a real-time **Flask** web dashboard:

1. **Wired / IP Hybrid Intrusion Detection**
   - **Rule-Based Detection:** Flags known suspicious patterns (SYN floods, excessive TCP resets, port scans) using interpretable thresholds.
   - **Statistical Anomaly Detection:** Scores deviations from calibrated benign traffic using robust **Median** and **Median Absolute Deviation (MAD)** statistics.
   - **Hybrid Engine:** Fuses rule and anomaly scores into a unified alert decision.

2. **Passive Wireless Monitoring (`ALFA AWUS036ACM`)**
   - Uses an external **ALFA Network dual-band AC1200 USB Wi-Fi adapter (AWUS036ACM)** in monitor mode (`wlan1`) to passively observe 2.4 GHz and 5 GHz IEEE 802.11 traffic.
   - Aggregates frame categories, channel frequencies, BSSIDs, beacon-only SSIDs, and RSSI statistics over **5-second windows** without capturing client probe-request SSIDs.

---

## ⚙️ Key Features

| Module | Capability |
| :--- | :--- |
| **Live IP Capture** | Captures IP packets via Scapy and tracks bidirectional flows (`5s` idle expiry, max `2,000` flows) |
| **Feature Extraction** | Computes flow duration, packet/byte rates, TCP flag ratios, and inter-arrival timing |
| **Rule Engine** | Detects SYN-heavy floods, TCP reset bursts, and multi-port scans |
| **Anomaly Detector** | Scores TCP flow deviations via calibrated Median + MAD robust z-scores |
| **Hybrid Engine** | Combines rule and anomaly scores (`0.60 / 0.40`) with high-severity rule priority |
| **Passive Wi-Fi Monitor** | Captures 802.11 `Dot11` + `RadioTap` metadata via **ALFA AWUS036ACM** (`wlan1`) |
| **Privacy-Aware Aggregation** | Collects SSIDs from **beacons only** (excludes client probe requests) in `5s` windows |
| **SQLite Persistence** | Stores security alerts (`events`) and wireless metrics (`wireless_observations`) |
| **Flask Web Dashboard** | Displays live alerts, observed access points, capture health, and CPU/RAM telemetry |

---

## 🏗️ System Architecture

The diagram below illustrates both independent capture pipelines—wired IP intrusion detection and passive 802.11 wireless monitoring—converging into SQLite and the Flask monitoring dashboard.

<p align="center">
  <img src="system_architecture.svg" alt="EdgeSentinel Dual-Pipeline System Architecture" width="100%">
</p>

### Pipeline A — Wired / IP Hybrid IDS
1. **Packet Capture (`src/capture/packet_capture.py`)** — Scapy reads IP packets from the wired/host interface and updates `logs/capture_status.json`.
2. **Bidirectional Flow Manager (`src/flow_manager/flow_manager.py`)** — Groups packets into bidirectional flows, expiring idle flows after `5` seconds (capped at `2,000` active flows).
3. **Feature Extraction (`src/feature_extraction/features.py`)** — Computes flow duration, packet/byte rates, TCP flags, and timing metrics.
4. **Parallel Detection** — Evaluates rule-based signatures (`rule_engine.py`) and, for TCP flows, scores deviations against the calibrated Median/MAD baseline (`anomaly_detector.py`).
5. **Hybrid Evaluation (`hybrid_engine.py`)** — Combines rule and anomaly scores; flagged flows are written to the `events` table in `logs/edgesentinel.db`.

### Pipeline B — Passive Wireless Monitor
1. **Monitor Interface (`ALFA AWUS036ACM`)** — Dual-band AC1200 USB Wi-Fi adapter operating in monitor mode on `wlan1` (2.4 GHz / 5 GHz).
2. **802.11 Frame Capture (`src/wireless/wireless_capture.py`)** — Sniffs `Dot11` and `RadioTap` headers via Scapy and atomically publishes `logs/wireless_capture_status.json`.
3. **Metadata & Privacy Filtering** — Extracts frame category (`MANAGEMENT`, `CONTROL`, `DATA`, `OTHER`), subtype, `BSSID`, `ChannelFrequency` (MHz), and `RSSI` (dBm); collects `SSID` **from Beacon frames only**.
4. **5-Second Window Aggregator** — Groups observations into `5s` windows (`frame_count`, weighted `avg_rssi`, `min_rssi`, `max_rssi`) and upserts them into `wireless_observations` in `logs/edgesentinel.db`.

---

## 🧠 Detection Methodology

### 1. Rule-Based Detection
Identifies known suspicious patterns using interpretable thresholds:

| Rule | Condition | Severity |
| :--- | :--- | :---: |
| **SYN-Heavy** | SYN ratio `>= 0.70` and SYN count `>= 5` | `HIGH` |
| **TCP Resets** | RST ratio `>= 0.30` and RST count `>= 3` | `MEDIUM` |
| **Port Scan** | `>= 10` unique destination ports in `10s` | `HIGH` |

### 2. Statistical Anomaly Detection
Uses **Median Absolute Deviation (MAD)** to measure deviation from benign TCP traffic without sensitivity to extreme outliers:

```text
robust_z = 0.6745 * (observed - baseline_median) / (baseline_MAD + epsilon)
```

- `observed` — Current flow feature value (packet rate, byte rate, SYN ratio, etc.)
- `baseline_median` — Median value in the calibrated benign baseline (`config/tcp_baseline.json`)
- `baseline_MAD` — Median Absolute Deviation in the baseline
- `epsilon` — Small constant preventing division by zero

### 3. Hybrid Detection Engine
Combines rule and statistical scores into a single weighted decision:

```text
hybrid_score = alpha * rule_score + (1 - alpha) * anomaly_score
```

| Parameter | Value |
| :--- | ---: |
| Rule Weight (`alpha`) | `0.60` |
| Anomaly Weight (`1 - alpha`) | `0.40` |
| Hybrid Alert Threshold | `0.35` |
| Medium Rule Score | `0.50` |
| High Rule Score | `1.00` |
| Statistical-Only Threshold | `0.875` |

> High-severity rule detections receive priority in the hybrid decision process.

---

## 📡 Wireless Monitoring Integration

EdgeSentinel integrates passive 802.11 RF visibility alongside wired NIDS monitoring using the **ALFA Network AWUS036ACM** dual-band AC1200 USB Wi-Fi adapter:

- **Interface & Hardware:** Defaults to `wlan1` (configurable via `--interface`) in monitor mode, supporting both `2.4 GHz` and `5 GHz` channels.
- **Privacy-Preserving Collection:** `extract_ssid()` inspects `Dot11Beacon` frames exclusively—client probe-request SSIDs are never recorded, and `get_bssid()` skips probe requests (`subtype == 4`) and multicast addresses.
- **Windowed Storage:** Observations are aggregated in memory over `5`-second epochs and flushed to SQLite (`wireless_observations`) with `ON CONFLICT DO UPDATE` weighted RSSI averaging.
- **Single-Radio Scope:** Passive capture is limited to the channel currently tuned on `wlan1`; a single radio cannot monitor all 2.4 GHz and 5 GHz channels simultaneously.

### Dashboard Wireless API Endpoints

| Endpoint | Method | Description |
| :--- | :---: | :--- |
| `/api/wireless/status` | `GET` | Live capture state, interface, PID, current frequency (MHz), and frame count |
| `/api/wireless/summary` | `GET` | Total frames, Management / Control / Data breakdown, and per-frequency counts |
| `/api/wireless/access-points` | `GET` | Top 50 observed BSSID/SSID pairs with frame counts and average/min/max RSSI |
| `/api/wireless/history` | `GET` | Latest 100 windowed entries from `wireless_observations` |

---

## 📈 Experimental Evaluation

EdgeSentinel's wired anomaly detector was evaluated using independently collected benign HTTP traffic (`6` analyzed features):

| Metric | Result |
| :--- | ---: |
| TCP Flows Evaluated | `215` |
| Median Anomaly Score | `0.3777` |
| 90th Percentile | `0.6461` |
| 95th Percentile | `0.6863` |
| Flows `>= 0.875` | `2` (`0.93%`) |

> [!NOTE]
> The `0.93%` figure is a dataset-specific observation on benign HTTP traffic, **not** a general false-positive rate. Attack recall and overall classification accuracy require evaluation with labeled malicious datasets.

<details>
<summary><strong>📊 Calibration Datasets</strong></summary>

| Dataset | TCP Flows |
| :--- | ---: |
| Controlled Benign Traffic | `258` |
| HTTP Traffic | `201` |
| Diverse HTTP Traffic | `144` |
| Independent HTTP Validation | `215` |

</details>

---

## 💻 Resource Monitoring

Snapshots observed during development on the **Raspberry Pi 3 Model B** (1 GB RAM):

| Metric | Observed Range |
| :--- | ---: |
| **RAM Usage (%)** | ~31–32% |
| **RAM Used** | ~291–297 MB |
| **RAM Available** | ~623–629 MB |
| **CPU Usage** | ~0–3.8% |

> These figures reflect development-time snapshots rather than long-duration multi-radio stress benchmarks.

---

## 🧰 Technology Stack

| Component | Technology |
| :--- | :--- |
| **Core Language** | Python 3.13 |
| **Packet & 802.11 Capture** | Scapy (`IP`, `TCP`, `Dot11`, `RadioTap`) |
| **Wireless Hardware** | ALFA Network AWUS036ACM (Dual-Band AC1200 USB Wi-Fi) |
| **Web Dashboard** | Flask |
| **Database** | SQLite (`logs/edgesentinel.db`) |
| **System Telemetry** | psutil |
| **Edge Host** | Raspberry Pi 3 Model B (Raspberry Pi OS) |

---

## 🚀 Installation

### Hardware Requirements
- **Raspberry Pi 3 Model B** (1 GB RAM) running Raspberry Pi OS
- **ALFA Network AWUS036ACM** dual-band AC1200 USB Wi-Fi adapter (for passive wireless monitoring)
- Laptop/workstation for SSH management and browser access

### Setup Steps

```bash
# 1. Clone the repository
git clone https://github.com/tejassinghsandhu/EdgeSentinel.git
cd EdgeSentinel

# 2. Create & activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 3. Install dependencies
pip install scapy flask psutil
```

---

## ▶️ Running EdgeSentinel

Run the dashboard, wired packet capture, and passive wireless monitor in separate terminals:

**Terminal 1 — Start the Flask Dashboard**
```bash
cd ~/EdgeSentinel
source .venv/bin/activate
python dashboard/app.py
```

**Terminal 2 — Start Wired / IP Packet Capture** *(requires elevated privileges)*
```bash
cd ~/EdgeSentinel
sudo -E .venv/bin/python src/capture/packet_capture.py
```

**Terminal 3 — Start Passive Wireless Monitor** *(requires monitor-mode `wlan1` & elevated privileges)*
```bash
cd ~/EdgeSentinel
sudo -E .venv/bin/python src/wireless/wireless_capture.py --interface wlan1
```

**Access the Dashboard**
Open in your browser (replace with your Raspberry Pi's IP address):
```text
http://<RASPBERRY_PI_IP>:5000
```
*Example (direct Ethernet link):* `http://192.168.137.2:5000`

---

## 🧪 Testing

Run the module-level regression tests from the project root with the virtual environment active:

```bash
python tests/test_flow_manager.py
python tests/test_features.py
python tests/test_detection.py
python tests/test_anomaly.py
python tests/test_hybrid.py
python tests/test_event_store.py
```

**Tested Components:** Bidirectional flow management, feature extraction, rule-based detection, statistical anomaly scoring, hybrid detection decisions, and SQLite event storage.

---

## 📂 Project Structure

<details>
<summary><strong>Click to expand directory tree</strong></summary>

```text
EdgeSentinel/
├── config/
│   └── tcp_baseline.json
├── dashboard/
│   ├── app.py
│   └── templates/
│       └── index.html
├── experiments/
│   └── calibration/
├── src/
│   ├── capture/
│   │   └── packet_capture.py
│   ├── detection/
│   │   ├── pipeline.py
│   │   ├── rule_engine.py
│   │   ├── anomaly_detector.py
│   │   └── hybrid_engine.py
│   ├── feature_extraction/
│   │   └── features.py
│   ├── flow_manager/
│   │   └── flow_manager.py
│   ├── monitoring/
│   │   └── resource_monitor.py
│   ├── storage/
│   │   └── event_store.py
│   └── wireless/
│       ├── __init__.py
│       └── wireless_capture.py
├── tests/
│   ├── test_flow_manager.py
│   ├── test_features.py
│   ├── test_detection.py
│   ├── test_anomaly.py
│   ├── test_hybrid.py
│   └── test_event_store.py
├── logs/
├── .gitignore
├── README.md
└── system_architecture.svg
```

</details>

---

## ⚠️ Limitations and Future Work

EdgeSentinel is an experimental research prototype. Planned improvements include:

- Evaluation with labeled benign and malicious traffic datasets (precision, recall, F1-score, ROC-AUC).
- Channel-hopping support or multi-radio coordination for broader 2.4 GHz / 5 GHz wireless coverage.
- Long-duration CPU, RAM, and packet-processing benchmarks under combined wired + wireless load.
- Adaptive baseline updates for evolving network behavior and additional protocol-aware rules.

---

## 👨‍💻 Author

**Tejas Singh Sandhu**
- GitHub: [@tejassinghsandhu](https://github.com/tejassinghsandhu)
- Repository: [EdgeSentinel](https://github.com/tejassinghsandhu/EdgeSentinel)

---

<div align="center">

**EdgeSentinel — Bringing Lightweight Network & Wireless Security to the Edge.**

⭐ *If you find this project interesting, consider starring the repository!*

</div>

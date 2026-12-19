<div align="center">

# 🛡️ EdgeSentinel

### A Resource-Aware Hybrid Network Intrusion Detection System for Edge Devices

**Lightweight. Adaptive. Research-driven.**

A software-based Network Intrusion Detection System (NIDS) combining rule-based detection and robust statistical anomaly detection, designed and evaluated on a **Raspberry Pi 3 Model B**.

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.13-blue?style=flat-square&logo=python&logoColor=white" alt="Python 3.13" />
  <img src="https://img.shields.io/badge/Platform-Raspberry%20Pi%203-C51A4A?style=flat-square&logo=raspberrypi&logoColor=white" alt="Raspberry Pi 3" />
  <img src="https://img.shields.io/badge/Detection-Hybrid-success?style=flat-square" alt="Hybrid Detection" />
  <img src="https://img.shields.io/badge/Packet%20Analysis-Scapy-orange?style=flat-square" alt="Scapy" />
  <img src="https://img.shields.io/badge/Dashboard-Flask-black?style=flat-square&logo=flask" alt="Flask" />
  <img src="https://img.shields.io/badge/Database-SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white" alt="SQLite" />
  <img src="https://img.shields.io/badge/Status-Research%20Prototype-purple?style=flat-square" alt="Research Prototype" />
</p>

</div>

---

## 📌 Table of Contents

- [Overview](#-overview)
- [Research Motivation](#-research-motivation)
- [Key Features](#-key-features)
- [System Architecture](#-system-architecture)
- [Detection Methodology](#-detection-methodology)
- [Experimental Evaluation](#-experimental-evaluation)
- [Resource Monitoring](#-resource-monitoring)
- [Technology Stack](#-technology-stack)
- [Installation](#-installation)
- [Running EdgeSentinel](#-running-edgesentinel)
- [Testing](#-testing)
- [Project Structure](#-project-structure)
- [Limitations & Future Work](#-limitations-and-future-work)
- [Author](#-author)

---

## 🔍 Overview

**EdgeSentinel** is a lightweight, hybrid Network Intrusion Detection System built for resource-constrained edge computing environments.

Traditional intrusion detection systems often require heavy compute resources, making them impractical for low-cost edge hardware. EdgeSentinel solves this by combining two complementary approaches:

1. **Rule-Based Detection** — Flags suspicious network behavior using predefined traffic thresholds.
2. **Statistical Anomaly Detection** — Spots deviations from benign traffic using robust statistics based on the **Median** and **Median Absolute Deviation (MAD)**.

A hybrid engine merges both outputs to generate security events, which are logged in **SQLite** and visualized in real time through a **Flask** dashboard.

> **Target Hardware:** Raspberry Pi 3 Model B (1 GB RAM)  
> **Implementation:** 100% software-based — no extra sensors or hardware modules required.

---

## 🎯 Research Motivation

This project explores whether intelligent network monitoring and intrusion detection can run reliably on inexpensive edge hardware.

**Primary Objectives:**
- Build a lightweight packet-processing and flow-monitoring pipeline.
- Combine signature-like rule detection with statistical anomaly detection.
- Evaluate robust statistical methods for identifying unusual network behavior.
- Validate the system against benign network traffic datasets.
- Track real-world CPU and memory usage during operation.
- Study the trade-off between detection sensitivity and computational efficiency.

---

## ⚙️ Key Features

| Feature | Description |
| :--- | :--- |
| **Live Capture** | Captures network packets via Scapy |
| **Flow Tracking** | Groups packets into bidirectional flows |
| **Feature Extraction** | Computes packet, byte, timing & TCP metrics |
| **Rule Engine** | Detects SYN floods, TCP resets & port scans |
| **Anomaly Detection** | Scores deviations via Median + MAD |
| **Hybrid Engine** | Combines rule and anomaly scores |
| **Event Storage** | Persists security alerts in SQLite |
| **Web Dashboard** | Real-time monitoring interface with Flask |
| **Resource Monitor** | Tracks live CPU and RAM consumption |
| **Calibration** | Supports benign baseline collection |

---

## 🏗️ System Architecture

EdgeSentinel uses a modular, sequential pipeline from raw packet capture to dashboard visualization.

```mermaid
flowchart TD
    A["🌐 Live Network Traffic"] --> B["📡 Packet Capture (Scapy)"]
    B --> C["🔄 Bidirectional Flow Manager"]
    C --> D["🧮 Feature Extraction"]

    D --> E["🛡️ Rule-Based Detector"]
    D --> F["📊 Anomaly Detector (Median + MAD)"]

    E --> G["⚖️ Hybrid Detection Engine"]
    F --> G

    G --> H["🗄️ SQLite Event Store"]
    H --> I["📈 Flask Monitoring Dashboard"]

    J["💻 CPU & RAM Monitor"] --> I

    classDef input fill:#dbeafe,stroke:#2563eb,color:#172554
    classDef detection fill:#fef3c7,stroke:#d97706,color:#78350f
    classDef hybrid fill:#ede9fe,stroke:#7c3aed,color:#3b0764
    classDef output fill:#dcfce7,stroke:#16a34a,color:#14532d

    class A,B,C,D input
    class E,F detection
    class G hybrid
    class H,I,J output
```

### Processing Stages
1. **Packet Capture** — Reads packets from the active network interface.
2. **Flow Management** — Aggregates packets into bidirectional flows.
3. **Feature Extraction** — Computes statistical and TCP-level characteristics.
4. **Parallel Detection** — Runs rule and anomaly detectors simultaneously.
5. **Hybrid Evaluation** — Fuses both signals into a unified final score.
6. **Event Storage** — Saves flagged security events to SQLite.
7. **Visualization** — Serves live alerts and system metrics via Flask.

---

## 🧠 Detection Methodology

### 1. Rule-Based Detection
Identifies known suspicious patterns using interpretable, predefined thresholds.

| Rule | Condition | Severity |
| :--- | :--- | :---: |
| **SYN-Heavy** | SYN ratio $\ge 0.70$ and count $\ge 5$ | `HIGH` |
| **TCP Resets** | RST ratio $\ge 0.30$ and count $\ge 3$ | `MEDIUM` |
| **Port Scan** | $\ge 10$ unique destination ports in 10s | `HIGH` |

### 2. Statistical Anomaly Detection
Uses **Median Absolute Deviation (MAD)** to measure deviation from benign traffic. Unlike standard deviation, MAD is resilient against extreme outliers in network traffic.

$$Z_r = \frac{0.6745 \cdot (x - \text{Median})}{\text{MAD} + \epsilon}$$

- $x$: Observed feature value
- $\text{Median}$: Baseline feature median
- $\text{MAD}$: Median Absolute Deviation
- $\epsilon$: Small constant preventing division by zero

*Evaluated characteristics include **packet rate**, **byte rate**, and **SYN ratio**.*

### 3. Hybrid Detection Engine
Combines both detectors into a single weighted decision score:

$$S = \alpha R + (1 - \alpha) A$$

- $S$: Final hybrid score
- $R$: Rule-based score
- $A$: Statistical anomaly score
- $\alpha$: Weight assigned to rule-based detection

| Parameter | Value |
| :--- | ---: |
| Rule Weight ($\alpha$) | `0.60` |
| Anomaly Weight ($1 - \alpha$) | `0.40` |
| Hybrid Threshold | `0.35` |
| Medium Rule Score | `0.50` |
| High Rule Score | `1.00` |
| Statistical-Only Threshold | `0.875` |

> High-severity rule detections receive priority in the hybrid decision process.

---

## 📈 Experimental Evaluation

EdgeSentinel was evaluated using independently collected benign HTTP traffic to observe the behavior of its statistical anomaly detector.

### Independent Benign Validation

| Metric | Result |
| :--- | ---: |
| TCP Flows Evaluated | `215` |
| Features Analyzed | `6` |
| Median Anomaly Score | `0.3777` |
| 90th Percentile | `0.6461` |
| 95th Percentile | `0.6863` |
| Flows $\ge 0.875$ | `2` |
| Alert-Candidate Rate | `0.93%` |

> **Important Note:** This `0.93%` figure is a dataset-specific observation on benign traffic, **not** a general false-positive rate. Attack detection performance, recall, and overall accuracy require further evaluation with labeled malicious datasets.

### Calibration Datasets

| Dataset | TCP Flows |
| :--- | ---: |
| Controlled Benign Traffic | `258` |
| HTTP Traffic | `201` |
| Diverse HTTP Traffic | `144` |
| Independent HTTP Validation | `215` |

---

## 💻 Resource Monitoring

Snapshots observed during development on the **Raspberry Pi 3 Model B**:

| Metric | Observed Range |
| :--- | ---: |
| **RAM Usage (%)** | ~31–32% |
| **RAM Used** | ~291–297 MB |
| **RAM Available** | ~623–629 MB |
| **CPU Usage** | ~0–3.8% |

> These figures reflect development-time snapshots rather than long-duration stress benchmarks.

---

## 🧰 Technology Stack

| Technology | Purpose |
| :--- | :--- |
| **Python** | Core application & detection logic |
| **Scapy** | Live packet capture & dissection |
| **Flask** | Lightweight web dashboard |
| **SQLite** | Local security event storage |
| **psutil** | CPU and memory telemetry |
| **Raspberry Pi OS** | Target Linux environment |
| **Git & GitHub** | Version control |

---

## 🚀 Installation

### Hardware Requirements
- Raspberry Pi 3 Model B (1 GB RAM)
- Raspberry Pi OS with network connectivity
- Laptop/computer for remote SSH & browser access

### Setup Steps

```bash
# 1. Clone the repository
git clone [https://github.com/tejassinghsandhu/EdgeSentinel.git](https://github.com/tejassinghsandhu/EdgeSentinel.git)
cd EdgeSentinel

# 2. Create & activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 3. Install dependencies
pip install scapy flask psutil
```

---

## ▶️ Running EdgeSentinel

The dashboard and packet capture run in two separate terminals.

**Terminal 1 — Start the Dashboard**
```bash
cd ~/EdgeSentinel
source .venv/bin/activate
python dashboard/app.py
```

**Terminal 2 — Start Packet Capture** *(requires elevated privileges)*
```bash
cd ~/EdgeSentinel
sudo -E .venv/bin/python src/capture/packet_capture.py
```

**Access the Dashboard**
Open in your browser (replace with your Pi's IP address):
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

**Tested Components:**
- Bidirectional flow management
- Feature extraction
- Rule-based detection
- Statistical anomaly scoring
- Hybrid detection decisions
- SQLite event storage & integrity

> ✅ **Status:** All 6 regression tests passed during development.

---

## 📂 Project Structure

<details>
<summary><b>Click to expand directory tree</b></summary>

```text
EdgeSentinel/
├── config/
│   └── tcp_baseline.json
├── dashboard/
│   ├── app.py
│   └── templates/
├── experiments/
│   ├── calibration/
│   ├── threshold_analysis/
│   ├── resource_benchmarking/
│   └── baseline_evaluation/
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
│   └── storage/
│       └── event_store.py
├── tests/
│   ├── test_flow_manager.py
│   ├── test_features.py
│   ├── test_detection.py
│   ├── test_anomaly.py
│   ├── test_hybrid.py
│   └── test_event_store.py
├── logs/
├── .gitignore
└── README.md
```

</details>

---

## ⚠️ Limitations and Future Work

EdgeSentinel is an experimental research prototype. Planned improvements include:

- Evaluation with labeled benign and malicious traffic datasets.
- Measuring precision, recall, F1-score, and ROC-AUC.
- Controlled attack simulations and broader threshold calibration.
- Long-duration CPU, RAM, and packet-processing benchmarks.
- Better handling of encrypted and high-volume traffic.
- Adaptive baseline updates for evolving network behavior.
- Additional detection rules and protocol-aware features.

---

## 👨‍💻 Author

**Tejas Singh Sandhu**  
- GitHub: [@tejassinghsandhu](https://github.com/tejassinghsandhu)  
- Repository: [EdgeSentinel](https://github.com/tejassinghsandhu/EdgeSentinel)

---

<div align="center">

**EdgeSentinel — Bringing Lightweight Network Security to the Edge.**

⭐ *If you find this project interesting, consider starring the repository!*

</div>

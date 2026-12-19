&#x20;\<div align="center">

# 🛡️ EdgeSentinel

### A Resource-Aware Hybrid Network Intrusion Detection System for Edge Devices

**Lightweight. Adaptive. Research-driven.**

A software-based Network Intrusion Detection System (NIDS) combining rule-based detection and robust statistical anomaly detection, designed and evaluated on a resource-constrained Raspberry Pi 3 Model B.

\<p>   \<img src="[https://img.shields.io/badge/Python-3.13-blue?logo=python&logoColor=white](https://img.shields.io/badge/Python-3.13-blue?logo=python\&logoColor=white)" />   \<img src="[https://img.shields.io/badge/Platform-Raspberry%20Pi%203-C51A4A?logo=raspberrypi&logoColor=white](https://img.shields.io/badge/Platform-Raspberry%20Pi%203-C51A4A?logo=raspberrypi\&logoColor=white)" />   \<img src="[https://img.shields.io/badge/Detection-Hybrid-success](https://img.shields.io/badge/Detection-Hybrid-success)" />   \<img src="[https://img.shields.io/badge/Packet%20Analysis-Scapy-orange](https://img.shields.io/badge/Packet%20Analysis-Scapy-orange)" />   \<img src="[https://img.shields.io/badge/Dashboard-Flask-black?logo=flask](https://img.shields.io/badge/Dashboard-Flask-black?logo=flask)" />   \<img src="[https://img.shields.io/badge/Database-SQLite-blue?logo=sqlite](https://img.shields.io/badge/Database-SQLite-blue?logo=sqlite)" />   \<img src="[https://img.shields.io/badge/Project-Research%20Prototype-purple](https://img.shields.io/badge/Project-Research%20Prototype-purple)" /> \</p>

\</div>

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
- [Limitations and Future Work](#-limitations-and-future-work)
- [Author](#-author)

---

## 🔍 Overview

EdgeSentinel is a lightweight, hybrid Network Intrusion Detection System developed for resource-constrained edge computing environments.

Traditional intrusion detection systems can require substantial computational resources, making their deployment on low-cost edge devices challenging.

EdgeSentinel addresses this challenge by combining two complementary detection approaches:

1. **Rule-Based Detection:** Identifies suspicious network behaviour using predefined traffic characteristics and thresholds.
2. **Statistical Anomaly Detection:** Identifies deviations from benign traffic behaviour using robust statistical techniques based on the median and Median Absolute Deviation (MAD).

A hybrid detection engine combines the outputs of both approaches to generate security events, which are stored in an SQLite database and presented through a real-time Flask monitoring dashboard.

**Target Hardware:** Raspberry Pi 3 Model B (1 GB RAM)

**Implementation:** Entirely software-based, without requiring additional sensors or hardware modules.

---

## 🎯 Research Motivation

The project explores the feasibility of deploying intelligent network monitoring and intrusion detection capabilities on inexpensive, resource-constrained edge devices.

The primary research objectives are:

- Develop a lightweight packet-processing and network-flow monitoring pipeline.
- Combine signature-like rule detection with statistical anomaly detection.
- Investigate robust statistical techniques for identifying unusual network behaviour.
- Evaluate the system using benign network traffic datasets.
- Monitor CPU and memory consumption during operation.
- Explore the trade-off between detection sensitivity and computational efficiency.

---

## ⚙️ Key Features

| Feature                       | Description                                                         |
| ----------------------------- | ------------------------------------------------------------------- |
| Live Packet Capture           | Captures network packets using Scapy.                               |
| Bidirectional Flow Tracking   | Groups packets into network flows.                                  |
| Feature Extraction            | Extracts packet, byte, timing and TCP-related features.             |
| Rule-Based Detection          | Identifies SYN-heavy activity, excessive TCP resets and port scans. |
| Statistical Anomaly Detection | Uses robust statistical deviation scoring.                          |
| Hybrid Detection Engine       | Combines rule and anomaly scores.                                   |
| Event Storage                 | Stores generated security events in SQLite.                         |
| Monitoring Dashboard          | Provides a web-based interface using Flask.                         |
| Resource Monitoring           | Tracks CPU and memory utilisation.                                  |
| Traffic Calibration           | Supports benign traffic collection and evaluation.                  |

---

## 🏗️ System Architecture

EdgeSentinel follows a modular processing architecture.

### Detection Pipeline

```mermaid
flowchart TD
    A["🌐 Live Network Traffic"] --> B["📡 Packet Capture<br/>Scapy"]
    B --> C["🔄 Bidirectional Flow Manager"]
    C --> D["🧮 Feature Extraction"]

    D --> E["Rule-Based Detector"]
    D --> F["Statistical Anomaly Detector<br/>Median + MAD"]

    E --> G["⚖️ Hybrid Detection Engine"]
    F --> G

    G --> H["🗄️ SQLite Event Store"]
    H --> I["📊 Flask Monitoring Dashboard"]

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

1. **Packet Capture:** Network packets are captured from the selected interface.
2. **Flow Management:** Packets are grouped into bidirectional network flows.
3. **Feature Extraction:** Statistical and traffic-related characteristics are calculated.
4. **Parallel Detection:** Rule-based and statistical anomaly detectors analyse the extracted features.
5. **Hybrid Evaluation:** Detection outputs are combined into a final score.
6. **Event Storage:** Security events are persisted in SQLite.
7. **Visualisation:** The Flask dashboard displays monitoring information and detected events.

---

## 🧠 Detection Methodology

### 1. Rule-Based Detection

The rule engine identifies suspicious network activity using predefined thresholds.

| Detection Rule       | Condition                                              | Severity |
| -------------------- | ------------------------------------------------------ | -------- |
| SYN-Heavy Activity   | SYN ratio ≥ 0.70 and SYN count ≥ 5                     | HIGH     |
| Excessive TCP Resets | RST ratio ≥ 0.30 and RST count ≥ 3                     | MEDIUM   |
| Port Scan Activity   | At least 10 unique destination ports within 10 seconds | HIGH     |

These rules provide interpretable detection conditions for selected network behaviours.

### 2. Statistical Anomaly Detection

EdgeSentinel uses the Median Absolute Deviation (MAD) to measure deviations from benign traffic characteristics.

Unlike standard deviation, MAD is less sensitive to extreme observations, making it useful for analysing network traffic containing outliers.

The robust Z-score is calculated as:

[
Z_r = \frac{0.6745(x-\text{Median})}{MAD+\epsilon}
]

Where:

- (x) = Observed feature value
- Median = Median of the baseline feature distribution
- MAD = Median Absolute Deviation
- (\epsilon) = Small constant to prevent division by zero

The anomaly detector evaluates selected traffic characteristics, including:

- Packet rate
- Byte rate
- SYN ratio

### 3. Hybrid Detection Engine

The hybrid engine combines rule-based and statistical anomaly scores.

[
S = \alpha R + (1-\alpha)A
]

Where:

- (S) = Final hybrid score
- (R) = Rule-based detection score
- (A) = Statistical anomaly score
- (\alpha) = Weight assigned to rule-based detection

The implemented configuration uses:

| Parameter                        | Value |
| -------------------------------- | ----: |
| Rule Weight ((\alpha))           |   0.6 |
| Anomaly Weight                   |   0.4 |
| Hybrid Threshold                 |  0.35 |
| Medium Rule Score                |   0.5 |
| High Rule Score                  |   1.0 |
| Statistical-Only Alert Threshold | 0.875 |

High-severity rule detections receive priority in the hybrid decision process.

---

## 📈 Experimental Evaluation

EdgeSentinel was evaluated using independently collected benign HTTP traffic to examine the behaviour of its statistical anomaly detector.

### Independent Benign Validation Dataset

| Parameter                     | Result |
| ----------------------------- | -----: |
| TCP Flows Evaluated           |    215 |
| Features Analysed             |      6 |
| Median Anomaly Score          | 0.3777 |
| 90th Percentile               | 0.6461 |
| 95th Percentile               | 0.6863 |
| Flows at or Above 0.875       |      2 |
| Observed Alert-Candidate Rate |  0.93% |

### Interpretation

- The majority of evaluated benign flows remained below the statistical-only alert threshold.
- Two flows exceeded or reached the configured threshold.
- The observed alert-candidate rate was approximately 0.93% for this particular validation dataset.

**Important:** This is a dataset-specific observation, not a general false-positive rate. The validation dataset contains benign traffic and does not establish attack detection performance, recall, or overall classification accuracy.

### Benign Traffic Calibration

Multiple traffic datasets were collected to examine normal network behaviour under different conditions.

| Dataset                     | TCP Flows |
| --------------------------- | --------: |
| Controlled Benign Traffic   |       258 |
| HTTP Traffic                |       201 |
| Diverse HTTP Traffic        |       144 |
| Independent HTTP Validation |       215 |

The datasets support baseline analysis, threshold examination and independent benign-traffic evaluation.

---

## 💻 Resource Monitoring

Resource utilisation was observed during development on the target Raspberry Pi platform.

| Metric          |           Observed Value |
| --------------- | -----------------------: |
| RAM Utilisation |     Approximately 31–32% |
| RAM Used        | Approximately 291–297 MB |
| RAM Available   | Approximately 623–629 MB |
| CPU Utilisation |     Approximately 0–3.8% |

These values represent observed development-time snapshots, not a controlled long-duration performance benchmark.

The resource monitor is integrated into the system to support further evaluation of the computational overhead associated with packet capture, feature extraction and detection.

---

## 🧰 Technology Stack

| Technology              | Purpose                             |
| ----------------------- | ----------------------------------- |
| Python                  | Core implementation                 |
| Scapy                   | Network packet capture and analysis |
| Flask                   | Web monitoring dashboard            |
| SQLite                  | Security event storage              |
| psutil                  | CPU and memory monitoring           |
| Linux / Raspberry Pi OS | Target operating system             |
| Git & GitHub            | Version control                     |

---

## 🚀 Installation

### Hardware Requirements

- Raspberry Pi 3 Model B
- 1 GB RAM
- Raspberry Pi OS
- Network connectivity
- Laptop or computer for remote access

No additional sensors or hardware modules are required.

### 1. Clone the Repository

```bash
git clone https://github.com/tejassinghsandhu/EdgeSentinel.git
cd EdgeSentinel
```

### 2. Create a Virtual Environment

```bash
python3 -m venv .venv
```

### 3. Activate the Environment

```bash
source .venv/bin/activate
```

### 4. Install Dependencies

```bash
pip install scapy flask psutil
```

---

## ▶️ Running EdgeSentinel

The dashboard and packet capture process run separately.

### Terminal 1 — Start the Dashboard

```bash
cd ~/EdgeSentinel
source .venv/bin/activate
python dashboard/app.py
```

### Terminal 2 — Start Packet Capture

```bash
cd ~/EdgeSentinel
sudo -E .venv/bin/python src/capture/packet_capture.py
```

Packet capture may require elevated privileges to access the network interface.

### Access the Dashboard

Open the following URL in a browser:

```text
http://<RASPBERRY_PI_IP>:5000
```

For example:

```text
http://192.168.137.2:5000
```

The example address applies when the Raspberry Pi is connected to the laptop through the configured Ethernet connection.

---

## 🧪 Testing

The project includes individual regression tests for its primary modules.

Run the tests from the project root with the virtual environment activated:

```bash
python tests/test_flow_manager.py
python tests/test_features.py
python tests/test_detection.py
python tests/test_anomaly.py
python tests/test_hybrid.py
python tests/test_event_store.py
```

### Tested Components

- Bidirectional flow management
- Feature extraction
- Rule-based detection
- Statistical anomaly scoring
- Hybrid detection decisions
- SQLite event storage and integrity

**Development status:** All six listed regression tests passed during project development.

---

## 📂 Project Structure

```text
EdgeSentinel/
│
├── config/
│   └── tcp_baseline.json
│
├── dashboard/
│   ├── app.py
│   └── templates/
│
├── experiments/
│   ├── calibration/
│   ├── threshold_analysis/
│   ├── resource_benchmarking/
│   └── baseline_evaluation/
│
├── src/
│   ├── capture/
│   │   └── packet_capture.py
│   │
│   ├── detection/
│   │   ├── pipeline.py
│   │   ├── rule_engine.py
│   │   ├── anomaly_detector.py
│   │   └── hybrid_engine.py
│   │
│   ├── feature_extraction/
│   │   └── features.py
│   │
│   ├── flow_manager/
│   │   └── flow_manager.py
│   │
│   ├── monitoring/
│   │   └── resource_monitor.py
│   │
│   └── storage/
│       └── event_store.py
│
├── tests/
│   ├── test_flow_manager.py
│   ├── test_features.py
│   ├── test_detection.py
│   ├── test_anomaly.py
│   ├── test_hybrid.py
│   └── test_event_store.py
│
├── logs/
├── .gitignore
└── README.md
```

---

## ⚠️ Limitations and Future Work

EdgeSentinel is an experimental research prototype. Its current implementation provides a foundation for lightweight hybrid network monitoring, with several opportunities for further improvement.

Potential future developments include:

- Evaluation using labelled benign and malicious traffic datasets.
- Measurement of precision, recall, F1-score and ROC-AUC.
- More extensive threshold calibration across network environments.
- Evaluation of detection performance under controlled attack simulations.
- Long-duration CPU, RAM and packet-processing benchmarks.
- Improved handling of encrypted and high-volume network traffic.
- Adaptive baseline updates for changing network behaviour.
- Additional detection rules and protocol-aware features.

---

## 👨‍💻 Author

**Tejas Singh Sandhu**

- GitHub: [@tejassinghsandhu](https://github.com/tejassinghsandhu)
- Project Repository: [EdgeSentinel](https://github.com/tejassinghsandhu/EdgeSentinel)

---

\<div align="center">

**EdgeSentinel — Bringing Lightweight Network Security to the Edge.**

⭐ If you find this project interesting, consider starring the repository!

\</div>

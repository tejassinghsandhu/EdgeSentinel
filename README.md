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

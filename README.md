XeSoul

Mobile-First DNS Observability & Network Forensics Platform

"Status" (https://img.shields.io/badge/Status-Alpha%20Stable-green)
"Platform" (https://img.shields.io/badge/Platform-Termux%20%7C%20Linux-blue)
"Language" (https://img.shields.io/badge/Language-Python%203-yellow)

---

Overview

XeSoul is a lightweight, mobile-first DNS observability and network forensics platform designed for Termux and Linux environments.

The project focuses on evidence-driven DNS analysis, telemetry collection, anomaly correlation, and operational visibility through a terminal-based Network Operations Center (NOC).

Rather than making assumptions about network behavior, XeSoul emphasizes structured evidence collection, historical comparison, anomaly tracking, and reproducible observations.

Current Release

- Version: v1.1 Alpha Stable
- Status: Code Freeze
- Platform: Termux / Linux
- Language: Python 3

---

Core Features

Smart DNS Resolution

- DNS query execution
- Multi-provider DNS validation
- Response consistency verification
- Operational telemetry integration

Network Forensics Engine

- Cloudflare DNS-over-HTTPS auditing
- Google DNS-over-HTTPS auditing
- TTL anomaly detection
- Historical IP drift analysis
- Evidence-based risk scoring
- Cross-provider consistency validation

Telemetry Pipeline

- Structured JSON event logging
- Historical event retention
- Safe log rotation engine
- Archive lifecycle management
- Operational metric collection

NOC Dashboard

- Real-time telemetry statistics
- DNS success-rate monitoring
- Forensic anomaly analytics
- Top anomaly target tracking
- Archive storage statistics
- Infrastructure health monitoring

---

Architecture

DNS Query
    │
    ▼
Telemetry Collector
    │
    ▼
Historical Storage
    │
    ▼
Forensic Correlation Engine
    │
    ▼
NOC Operations Dashboard

---

Current Stability Status

Component| Status
DNS Resolver| Stable
Telemetry Engine| Stable
Log Rotation Engine| Stable
Forensic Audit Engine| Stable
NOC Dashboard| Stable

---

Observability Layers

XeSoul currently operates across five primary observability layers:

1. DNS Resolution Layer
2. Telemetry Collection Layer
3. Historical Evidence Layer
4. Forensic Correlation Layer
5. Operational Visibility Layer

---

Project Goals

- Collect trustworthy DNS telemetry
- Preserve historical evidence
- Reduce false positives through calibration
- Improve operational visibility
- Support long-term network research
- Provide a lightweight mobile-first observability platform

---

Roadmap

v1.2

- Retention Manager
- Trend Analytics Engine
- Domain History Index
- Long-Term Telemetry Analytics
- Historical Correlation Enhancements

Future Research

- Geo Drift Analysis
- Subnet Reputation Engine
- DNS Provider Benchmarking
- Extended Network Intelligence Modules

---

Disclaimer

XeSoul is an observability and forensic experimentation platform.

Anomaly detection results should not be interpreted as proof of DNS spoofing, censorship, interception, filtering, or malicious activity without additional independent evidence and verification.

The project is intended for research, educational purposes, telemetry collection, and network analysis.

---

Release Notes

XeSoul v1.1 Alpha Stable

This release focuses on:

- Telemetry reliability
- Safe log rotation
- Historical evidence tracking
- Anomaly correlation
- NOC operational visibility
- Reduced false-positive classifications

The primary goal of v1.1 is not detection accuracy, but trustworthy data collection and reproducible network observations.

---

License

MIT License

---

Author

Subir Maity

XeSoul Project
Mobile-First DNS Observability & Network Forensics Research Platform

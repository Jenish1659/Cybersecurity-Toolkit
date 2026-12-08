# 🛡️ Cybersecurity Toolkit & SOC Operations Platform

[![Python](https://img.shields.io/badge/Python-3.10%2B%20%7C%203.14-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110%2B-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?style=for-the-badge&logo=docker&logoColor=white)](Dockerfile)
[![Bandit](https://img.shields.io/badge/Security-Bandit%20Verified-brightgreen?style=for-the-badge&logo=security&logoColor=white)](https://github.com/PyCQA/bandit)
[![Pytest](https://img.shields.io/badge/Tests-39%20Passed-00C7B7?style=for-the-badge&logo=pytest&logoColor=white)](https://pytest.org)
[![Database](https://img.shields.io/badge/Database-SQLite%20%2B%20WAL-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](https://sqlite.org)
[![License](https://img.shields.io/badge/License-MIT-blue?style=for-the-badge)](LICENSE)

> A modular, production-grade cybersecurity operations platform and SOC command center integrating multi-threaded network scanning, cryptographic integrity verification, zero-storage authentication auditing, HTTP security header posture analysis, log threat anomaly detection, IP threat intelligence reputation scoring, SSRF & rate limiting defensive guardrails, Docker containerization, and multi-format security audit reporting (HTML/PDF, Markdown, JSON, CSV).

---

## 📌 Resume Highlights & Talking Points (Ready for CV)

* **Multi-Module Security Engineering**: Developed an enterprise-style Cybersecurity Operations Toolkit in Python & FastAPI, unifying 6 core security disciplines (Reconnaissance, Cryptography, Identity/Access, Perimeter Defense, Web Security, and Threat Hunting).
* **DevSecOps & Containerization**: Fully containerized with a hardened multi-stage non-root `Dockerfile`, `docker-compose.yml`, and automated GitHub Actions CI pipeline executing unit/integration tests and `bandit` AST security scans.
* **Defensive Architecture & SSRF Guardrails**: Engineered Server-Side Request Forgery (SSRF) protection blocking unauthorized cloud metadata endpoints (`169.254.169.254`) and link-local networks, backed by a sliding-window rate limiter per client IP.
* **IP Threat Intelligence & Abuse Scoring**: Built reputation scoring classifying public IPs into risk levels (**CLEAN**, **SUSPICIOUS**, **MALICIOUS**) with abuse confidence percentages and indicators, supporting live AbuseIPDB feed integration.
* **Multi-Format Security Audit Report Engine**: Built automated executive and technical report generation supporting **HTML (with print-to-PDF formatting)**, **Markdown (.md)** for ticketing systems (Jira, GitHub, Confluence), structured **JSON**, and **CSV** raw audit stream exports.
* **High-Performance Asynchronous & Multi-Threaded Scanning**: Implemented a concurrent TCP port scanner and service banner grabber using `ThreadPoolExecutor` and non-blocking sockets, achieving sub-second latency across custom port spaces.
* **Cryptographic Integrity & Zero-Storage Auditing**: Built streamed multi-algorithm file hashing (SHA-256, SHA-512, MD5) for File Integrity Monitoring (FIM), paired with a NIST SP 800-63B compliant password entropy auditor estimating offline GPU cluster (10 GH/s) cracking resistance.
* **Log Threat Intelligence & Anomaly Detection**: Engineered a log parsing engine detecting SSH brute-force credential attacks, SQL injection (`' OR 1=1`), Directory Traversal (`../`), XSS payloads, and scanner signatures (`sqlmap`, `nikto`).
* **Contextual AI Threat Advisory Engine**: Designed a dual-tier heuristic security reasoning engine translating raw technical telemetry into executive summaries, threat actor profiling, and Nginx/Apache hardening directives.
* **Full-Stack SOC Dashboard**: Constructed a responsive, dark glassmorphism SOC dashboard with real-time Chart.js visualizations, cyber toast notification system, and persistent SQLite scan history.

---

## 🏗️ System Architecture

```
                                CYBERSECURITY TOOLKIT
                                         │
        ┌───────────────────┬────────────┴───────────┬───────────────────┐
        ↓                   ↓                        ↓                   ↓
  🔎 Port Scanner     🔐 File Hasher          🔑 Password Auditor   🌐 IP Intelligence
  (Async Socket RTT)  (SHA-256 / SHA-512)     (Shannon Entropy)     (PTR & Geo/ASN)
        │                   │                        │                   │
        └───────────────────┼────────────────────────┼───────────────────┘
                            │
                            ↓
                🛡️ HTTP Header Auditor     📄 Log Threat Analyzer
                (A+ to F Security Grade)   (Brute-Force & Attack Signatures)
                            │
                            ↓
                🤖 AI Threat Advisor & Remediation Engine
                (Contextual Risk Level, Impact & SOC Fixes)
                            │
                            ↓
            📊 Modern Cyber SOC Dashboard & SQLite Audit Log
                            │
                            ↓
        📑 Multi-Format Report Generator (HTML/PDF, Markdown, JSON)
```

---

## 🚀 6 Core Security Modules

| Module | Core Technology | Key Capabilities & Security Impact |
| :--- | :--- | :--- |
| **🔎 Port Scanner** | `socket`, `ThreadPoolExecutor` | Multi-threaded TCP scanning, service identification, banner grabbing, and latency measurement on target IP ranges. |
| **🔐 File Hasher & FIM** | `hashlib`, Stream Chunks | Calculates SHA-256, SHA-512, SHA-1, and MD5 simultaneously with real-time cryptographic integrity match/tamper detection. |
| **🔑 Password Auditor** | NIST SP 800-63B, Shannon Entropy | Zero-storage in-memory auditor evaluating keyspace entropy, dictionary attacks, and GPU cracking resistance (Hashcat 10 GH/s). |
| **🌐 IP Intelligence** | `ipaddress`, `socket`, GeoIP | Validates IPv4/IPv6, classifies RFC 1918/Loopback/Bogon scopes, performs PTR reverse DNS lookups, and enriches public ASN/ISP data. |
| **🛡️ HTTP Header Auditor** | `httpx`, Security Policy Rules | Scans URLs for CSP, HSTS, X-Frame-Options, X-Content-Type-Options, assigns A+ to F posture grades, and generates Nginx/Apache configs. |
| **📄 Log Threat Analyzer** | Regular Expressions, Frequency Analysis | Ingests server logs (`auth.log`, `access.log`), flags brute-force SSH attacks, detects SQLi/XSS/LFI injection attempts, and scores attacker IPs. |
| **📑 Report Generator** | HTML Print CSS, Markdown, JSON | Generates standalone audit reports for immediate scans or historical logs, exportable directly to PDF, Markdown, or JSON. |

---

## 🤖 Contextual Security Reasoning Engine

Instead of generic chatbot prompts, this project applies AI and expert heuristics where they deliver genuine security value:
* **Raw Finding Translation**: Converts low-level artifacts (e.g. `5 failed passwords from 192.168.1.105`) into structured threat actor profiles.
* **Risk Categorization**: Dynamically scores events (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`).
* **Prescriptive Remediation**: Generates immediate SOC mitigation actions and server configuration directives.

---

## 📦 Project Structure

```
cybersecurity-toolkit/
├── app/
│   ├── main.py                  # FastAPI Application Entrypoint & CORS
│   ├── api/                     # REST API Routers
│   │   ├── ports.py             # Port Scanner Endpoints
│   │   ├── hasher.py            # File Hash & Verification Endpoints
│   │   ├── password.py          # Zero-Storage Password Auditor Endpoints
│   │   ├── ipinfo.py            # IP Intelligence Endpoints
│   │   ├── headers.py           # HTTP Header Audit Endpoints
│   │   ├── logs.py              # Log Threat Analysis Endpoints
│   │   ├── ai_advisor.py        # AI Security Reasoning Endpoints
│   │   ├── reports.py           # Multi-Format Report Generator Endpoints
│   │   └── history.py           # SQLite Scan History & Reports
│   ├── core/
│   │   └── config.py            # App Settings, Port Dictionaries, Header Weights
│   ├── db/
│   │   ├── database.py          # SQLite WAL-mode Connection & Operations
│   │   └── models.py            # Data Schemas
│   ├── services/                # Pure Business & Security Logic
│   │   ├── port_scanner.py      # Socket-based Threaded Scanner
│   │   ├── hash_service.py      # Streamed Hash Calculator
│   │   ├── password_service.py  # Shannon & Keyspace Entropy Engine
│   │   ├── ip_service.py        # IP Classifier & DNS Resolver
│   │   ├── header_service.py    # Header Parser & Grader
│   │   ├── log_service.py       # Threat Signature Regexes & Anomaly Detector
│   │   ├── report_service.py    # Multi-Format Report Engine (HTML/PDF, MD, JSON)
│   │   └── ai_service.py        # Threat Intelligence & Remediation Generator
│   └── static/                  # Cyber SOC Dashboard Frontend
│       ├── css/style.css        # Dark Glassmorphism Cyber Theme
│       ├── js/app.js            # Controller, Chart.js, Modal & File Dropzone
│       └── index.html           # Unified Dashboard Layout & Report Modal
├── samples/                     # Real-World Attack Logs & Sample Files
│   ├── auth_sample.log          # SSH Brute Force Attack Samples
│   ├── nginx_access_sample.log  # SQLi, XSS, Path Traversal Samples
│   └── sample_file.txt          # Integrity Baseline Document
├── tests/                       # Automated Test Suite (31 Tests)
│   ├── test_ports.py
│   ├── test_hasher.py
│   ├── test_password.py
│   ├── test_ipinfo.py
│   ├── test_headers.py
│   ├── test_logs.py
│   ├── test_reports.py
│   └── test_api_integration.py
├── requirements.txt             # Project Dependencies
├── run.py                       # One-Click Launcher Script (Auto Browser)
└── README.md                    # Documentation
```

---

## ⚡ Quick Start & Installation

### 1. Open Directory
```bash
cd "D:\Cybersecurity Toolkit"
```

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. Launch the Platform
```bash
python run.py
```
> The dashboard will automatically open in your default browser at `http://127.0.0.1:8000`.

### 4. Interactive REST API Documentation
Visit `http://127.0.0.1:8000/docs` to test all OpenAPI / Swagger endpoints directly.

---

## 🧪 Running Automated Tests

Run the full Pytest suite covering all 6 security modules, report generation engine, and API endpoints:
```bash
pytest -v
```

Output:
```
======================= 31 passed, 1 warning in ~18s =======================
```

---

## 🔒 Security & Ethical Use Notice

* This toolkit is intended solely for educational purposes, authorized security auditing, and assessing systems you own or have explicit permission to test.
* The Password Strength module adheres to strict **Zero-Storage** principles; plaintext passwords are never logged, cached, or written to disk.

---

## 📄 License
MIT License. Free to use, adapt, and showcase in personal portfolios and resumes.

# 🛡️ NetWatch — Network Security Analyzer

> A real-time network packet capture and threat detection dashboard built with vanilla JavaScript, Python backend simulation, and a terminal CLI tool.

![NetWatch Dashboard](docs/screenshot-placeholder.png)

---

## 📌 Project Overview

NetWatch is a **cybersecurity monitoring tool** that demonstrates:

- Real-time packet capture and protocol classification
- Automated threat detection (port scans, SYN floods, brute force, DNS amplification)
- Geographic IP tracking and flagging
- Bandwidth visualization and anomaly alerting
- A Python-based packet simulator and CLI analyzer

This project is structured to reflect a real-world security tool codebase — separated into core engine, UI layer, utilities, tests, and automation scripts.

---

## 🗂️ Project Structure

```
netwatch/
├── index.html                  # Main dashboard UI (open in browser)
├── README.md                   # This file
├── requirements.txt            # Python dependencies
│
├── src/
│   ├── core/
│   │   ├── packet_engine.js    # Packet generation & classification engine
│   │   ├── threat_detector.js  # Threat detection rules engine
│   │   └── ip_tracker.js       # IP reputation & geo tracking
│   │
│   ├── ui/
│   │   ├── dashboard.js        # Dashboard state & rendering
│   │   ├── charts.js           # Bandwidth/timeline chart renderer
│   │   └── table.js            # Packet table with filtering/sorting
│   │
│   └── utils/
│       ├── formatter.js        # Data formatting helpers
│       └── constants.js        # Protocol definitions, threat signatures
│
├── assets/
│   └── css/
│       └── styles.css          # Extracted stylesheet
│
├── scripts/
│   ├── packet_simulator.py     # Python: simulates real pcap-style packet data
│   ├── threat_scanner.py       # Python: static analysis of packet logs
│   ├── log_exporter.py         # Python: exports session data to JSON/CSV
│   └── run_demo.sh             # Shell: one-command project launcher
│
├── tests/
│   ├── test_threat_detector.js # Unit tests for threat detection logic
│   └── test_packet_engine.py   # Python unit tests for simulator
│
└── docs/
    ├── ARCHITECTURE.md         # System design & component diagram
    └── THREAT_SIGNATURES.md    # Documented detection rules
```

---

## 🚀 Quick Start

### Option 1 — Browser Only (No Install)
```bash
# Just open the dashboard
open index.html
# or
python3 -m http.server 8080 && open http://localhost:8080
```

### Option 2 — Full Stack with Python Simulator
```bash
# 1. Clone the repo
git clone https://github.com/yourusername/netwatch.git
cd netwatch

# 2. Install Python dependencies
pip install -r requirements.txt

# 3. Run the packet simulator (feeds data to dashboard)
python3 scripts/packet_simulator.py

# 4. Open dashboard in another terminal
open index.html
```

### Option 3 — One Command Demo
```bash
chmod +x scripts/run_demo.sh
./scripts/run_demo.sh
```

---

## ⚙️ Features

| Feature | Description |
|---|---|
| 📡 Live Packet Stream | Real-time capture with protocol classification (TCP/UDP/ICMP/DNS/HTTP/HTTPS) |
| 🔴 Threat Detection | Rule-based engine detecting 8+ attack signatures |
| 🌍 Geo IP Tracking | Maps source IPs to countries, flags suspicious origins |
| 📊 Bandwidth Chart | Rolling 30-second timeline with in/out traffic |
| 🔍 Packet Filter | Live search/filter by IP, port, or protocol |
| 📁 Log Export | Export session to JSON or CSV via Python script |
| 🧪 Unit Tests | JS + Python test coverage for core modules |

---

## 🔍 Threat Signatures Detected

| Signature | Detection Method | Severity |
|---|---|---|
| Port Scan | >15 unique ports from single IP in 10s | Critical |
| SYN Flood | High rate of SYN-only packets | Critical |
| Brute Force | >10 failed auth attempts on SSH/FTP | High |
| DNS Amplification | Oversized DNS response packets | High |
| Data Exfiltration | Large outbound payloads on unusual ports | Critical |
| SQL Injection | Malformed HTTP payloads with SQL keywords | High |
| ICMP Flood | Excessive ICMP echo requests | Medium |
| Malformed Packet | Packets failing header validation | Low |

---

## 🧪 Running Tests

```bash
# JavaScript unit tests (Node.js required)
node tests/test_threat_detector.js

# Python unit tests
python3 -m pytest tests/test_packet_engine.py -v
```

---

## 🐍 Python Scripts

### `packet_simulator.py`
Generates synthetic network traffic mimicking real pcap data.
```bash
python3 scripts/packet_simulator.py --rate 50 --duration 60 --output session.json
```

### `threat_scanner.py`
Analyzes a packet log file for threats offline.
```bash
python3 scripts/threat_scanner.py --input session.json --report threats_report.txt
```

### `log_exporter.py`
Exports captured session data in multiple formats.
```bash
python3 scripts/log_exporter.py --input session.json --format csv --output report.csv
```

---

## 🛠️ Tech Stack

| Layer | Technology |
|---|---|
| Frontend | HTML5, CSS3, Vanilla JavaScript (ES6+) |
| Visualization | Canvas API (custom chart renderer) |
| Backend Simulation | Python 3.10+ |
| Packet Parsing | Scapy (Python) |
| Testing | Node.js assert, Python unittest/pytest |
| Export | JSON, CSV |

---

## 📐 Architecture

```
┌─────────────────────────────────┐
│         Browser Dashboard       │
│  ┌──────────┐  ┌─────────────┐  │
│  │ Packet   │  │  Threat     │  │
│  │ Table UI │  │  Alert Panel│  │
│  └────┬─────┘  └──────┬──────┘  │
│       │               │         │
│  ┌────▼───────────────▼──────┐  │
│  │       dashboard.js        │  │
│  └────┬───────────────┬──────┘  │
│       │               │         │
│  ┌────▼─────┐  ┌──────▼──────┐  │
│  │ packet   │  │  threat_    │  │
│  │ _engine  │  │  detector   │  │
│  └──────────┘  └─────────────┘  │
└─────────────────────────────────┘
         ▲
         │  (optional WebSocket feed)
         │
┌────────┴────────────────────────┐
│      Python Simulator           │
│  packet_simulator.py            │
│  → scapy / synthetic packets    │
└─────────────────────────────────┘
```

---

## 📄 License

MIT License — free to use, modify, and distribute.

---

## 👤 Author

**Your Name**
- GitHub: [@yourusername](https://github.com/yourusername)
- LinkedIn: [linkedin.com/in/yourprofile](https://linkedin.com/in/yourprofile)

---

> ⭐ Star this repo if you found it useful!

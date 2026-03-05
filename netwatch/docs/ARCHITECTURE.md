# NetWatch — Architecture & Design

## Overview

NetWatch is designed as a **modular, layered architecture** separating the data engine, detection logic, UI rendering, and external tooling. Each layer has a single responsibility and communicates through clean interfaces.

---

## Layer Diagram

```
┌─────────────────────────────────────────────────────────┐
│                    Browser UI Layer                      │
│   index.html  ←  dashboard.js  ←  table.js / charts.js  │
└───────────────────────────┬─────────────────────────────┘
                            │ calls
┌───────────────────────────▼─────────────────────────────┐
│                    Core Engine Layer                     │
│   PacketEngine  ←→  ThreatDetector  ←→  IPTracker       │
└───────────────────────────┬─────────────────────────────┘
                            │ (optional WebSocket / file)
┌───────────────────────────▼─────────────────────────────┐
│                  Python Tooling Layer                    │
│   packet_simulator.py  |  threat_scanner.py             │
│   log_exporter.py      |  run_demo.sh                   │
└─────────────────────────────────────────────────────────┘
```

---

## Module Responsibilities

### `src/core/packet_engine.js`
- Generates or receives packet objects
- Classifies packets by protocol and service
- Maintains a rolling session window of recent packets
- Provides export and statistics APIs

### `src/core/threat_detector.js`
- Maintains per-IP sliding time windows
- Runs registered rule functions on every packet
- Emits `ThreatEvent` objects with signature ID, severity, and metadata
- Rules are stateless pure functions — easy to add/remove

### `src/core/ip_tracker.js`
- Tracks all unique source IPs seen in session
- Records geo-location, packet count, byte count, and port history
- Flags IPs based on blocklist or threat events
- Provides top-N and flagged-IP query APIs

### `src/ui/dashboard.js`
- Orchestrates all core modules
- Drives the render loop (200ms tick)
- Handles capture start/stop control
- Updates all DOM stat elements

### `src/ui/charts.js`
- Pure Canvas API renderer — no dependencies
- Accepts a rolling array of bandwidth samples
- Draws gradient fill + glow line + value label

### `src/ui/table.js`
- Builds and inserts packet table rows
- Applies live filter on keystroke
- Caps DOM rows to prevent memory growth

---

## Data Flow

```
tick (200ms)
  └─► PacketEngine.burst()
        └─► [Packet, ...]
              ├─► IPTracker.track(pkt)
              ├─► ThreatDetector.analyse(pkt)
              │     └─► [ThreatEvent, ...] → renderThreats()
              └─► PacketTable.addRow(pkt)

every 5 ticks (1s)
  └─► updateStats()
  └─► BandwidthChart.push(delta) → draw()

every 10 ticks (2s)
  └─► renderIPList()
  └─► renderThreats()
```

---

## Adding a New Detection Rule

1. Add a new signature to `src/utils/constants.js → THREAT_SIGNATURES`
2. Write a `_detectXxx(packet)` method in `ThreatDetector`
3. Register it in `this._rules` inside the constructor
4. Mirror the rule in `scripts/threat_scanner.py` for offline analysis

---

## Extending to Live Capture

Replace `PacketEngine.burst()` with a WebSocket listener:

```javascript
// In dashboard.js constructor:
const ws = new WebSocket('ws://localhost:9001');
ws.onmessage = (e) => {
  const pkt = JSON.parse(e.data);
  this.tracker.track(pkt);
  this.detector.analyse(pkt);
  this.table.addRow(pkt);
};
```

On the backend, pipe Scapy output:

```python
# In packet_simulator.py, replace synthetic generation with:
from scapy.all import sniff, IP, TCP
sniff(iface='eth0', prn=lambda p: ws_send(p[IP]))
```

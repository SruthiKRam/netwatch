/**
 * dashboard.js
 * NetWatch — Main dashboard controller.
 * Wires PacketEngine → ThreatDetector → IPTracker → UI components.
 */

import { PacketEngine }   from '../core/packet_engine.js';
import { ThreatDetector } from '../core/threat_detector.js';
import { IPTracker }      from '../core/ip_tracker.js';
import { BandwidthChart } from './charts.js';
import { PacketTable }    from './table.js';
import { CONFIG }         from '../utils/constants.js';
import { formatBytes, formatRate, formatNumber } from '../utils/formatter.js';

export class Dashboard {
  constructor() {
    this.engine   = new PacketEngine();
    this.detector = new ThreatDetector();
    this.tracker  = new IPTracker();

    this.capturing  = true;
    this.tickCount  = 0;
    this._lastBytes = 0;
    this._lastCount = 0;

    // UI components
    this.chart = new BandwidthChart(
      document.getElementById('bwChart')
    );
    this.table = new PacketTable(
      document.getElementById('packetTable'),
      document.getElementById('filterInput')
    );

    this._bindControls();
    this._startClock();
    this._startLoop();
    this._seedInitialThreat();

    window.addEventListener('resize', () => this.chart.draw());
    setTimeout(() => this.chart.draw(), 300);
  }

  // ─── LOOP ──────────────────────────────────────────────────────────────────

  _startLoop() {
    setInterval(() => {
      if (!this.capturing) return;
      this.tickCount++;

      // Generate & process packets
      const packets = this.engine.burst();
      for (const pkt of packets) {
        this.tracker.track(pkt);
        const events = this.detector.analyse(pkt);
        if (events.length) this._renderThreats();
        this.table.addRow(pkt);
      }

      // Periodic heavier updates
      if (this.tickCount % CONFIG.STATS_UPDATE_EVERY_N === 0) {
        this._updateStats();
        const delta = this.engine.totalBytes - this._lastBytes;
        this._lastBytes = this.engine.totalBytes;
        this.chart.push(delta);
        this.chart.draw();
      }

      if (this.tickCount % CONFIG.THREAT_UPDATE_EVERY_N === 0) {
        this._renderThreats();
        this._renderIPList();
      }
    }, CONFIG.TICK_INTERVAL_MS);
  }

  // ─── RENDER ────────────────────────────────────────────────────────────────

  _updateStats() {
    const pps   = this.engine.counter - this._lastCount;
    this._lastCount = this.engine.counter;
    const delta = this.engine.totalBytes - this._lastBytes;

    this._setText('statPackets', formatNumber(this.engine.counter));
    this._setText('statPPS',     pps + ' pkt/s');
    this._setText('statThreats', this.detector.threats.length);
    this._setText('statThreatSub',
      this.detector.bySeverity('critical').length + ' critical');
    this._setText('statBW',      formatBytes(this.engine.totalBytes));
    this._setText('statBWSub',
      `↑${formatRate(delta * 0.6)}  ↓${formatRate(delta * 0.4)}`);
    this._setText('statIPs',     this.tracker.uniqueCount);
    this._setText('statIPSub',   this.tracker.flaggedIPs().length + ' flagged');
  }

  _renderThreats() {
    const el     = document.getElementById('threatList');
    const sorted = this.detector.getSorted();
    el.innerHTML = sorted.map(t => `
      <div class="threat-item">
        <div class="threat-row1">
          <div class="threat-name">⚠ ${t.name}</div>
          <span class="severity sev-${t.severity}">${t.severity.toUpperCase()}</span>
        </div>
        <div class="threat-src">${t.src}</div>
        <div class="threat-time">${t.time}</div>
      </div>
    `).join('');
    this._setText('threatCount', sorted.length + ' alerts');
  }

  _renderIPList() {
    const top = this.tracker.topIPs(8);
    const max = top[0]?.count ?? 1;
    const el  = document.getElementById('ipList');
    el.innerHTML = top.map(entry => {
      const pct   = Math.round((entry.count / max) * 100);
      const color = entry.flagged ? 'var(--accent2)' : 'var(--accent)';
      return `
        <div class="ip-row">
          <span class="ip-flag">${entry.geo.flag}</span>
          <span class="ip-addr" style="color:${color}">${entry.ip}</span>
          <span class="ip-country">${entry.geo.country}</span>
          <span class="ip-count">${entry.count}</span>
          <div class="ip-bar">
            <div class="ip-fill" style="width:${pct}%;background:${color}"></div>
          </div>
        </div>`;
    }).join('');
    this._setText('geoCount', this.tracker.uniqueCount + ' unique');
  }

  // ─── CONTROLS ──────────────────────────────────────────────────────────────

  _bindControls() {
    document.getElementById('captureBtn')
      .addEventListener('click', () => this._toggleCapture());
  }

  _toggleCapture() {
    this.capturing = !this.capturing;
    const btn = document.getElementById('captureBtn');
    const ind = document.getElementById('captureIndicator');
    if (this.capturing) {
      btn.textContent = '⏹ STOP';
      btn.classList.remove('stop');
      ind.classList.remove('paused');
    } else {
      btn.textContent = '▶ START';
      btn.classList.add('stop');
      ind.classList.add('paused');
    }
  }

  // ─── CLOCK ─────────────────────────────────────────────────────────────────

  _startClock() {
    const tick = () => {
      const el = document.getElementById('clock');
      if (el) el.textContent = new Date().toLocaleTimeString('en-GB', { hour12: false });
    };
    tick();
    setInterval(tick, 1000);
  }

  // ─── HELPERS ───────────────────────────────────────────────────────────────

  _setText(id, value) {
    const el = document.getElementById(id);
    if (el) el.textContent = value;
  }

  _seedInitialThreat() {
    setTimeout(() => {
      const flagged = this.engine.ipPool.find(x => x.flagged);
      if (flagged) {
        this.detector._record(this.detector._makeEvent('PORT_SCAN', flagged.ip));
        this._renderThreats();
      }
    }, 800);
  }
}

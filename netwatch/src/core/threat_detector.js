/**
 * threat_detector.js
 * NetWatch — Rule-based threat detection engine.
 *
 * Each detector is a pure function: (recentPackets, packet) → ThreatEvent | null
 * Detectors are registered in the RULES array and run on every new packet.
 */

import { THREAT_SIGNATURES, CONFIG, SEVERITY_ORDER } from '../utils/constants.js';
import { timestampShort } from '../utils/formatter.js';

/** @typedef {{ id: string, name: string, severity: string, src: string, time: string, description: string, mitigation: string }} ThreatEvent */

export class ThreatDetector {
  constructor() {
    /** @type {ThreatEvent[]} */
    this.threats = [];

    // Per-IP sliding window counters { ip: { ports: Set, synCount, authFails, icmpCount } }
    this._windows = {};

    // Sliding window duration in ms
    this._windowMs = 10_000;

    // Register all detection rules
    this._rules = [
      this._detectPortScan.bind(this),
      this._detectSynFlood.bind(this),
      this._detectBruteForce.bind(this),
      this._detectDNSAmplification.bind(this),
      this._detectDataExfil.bind(this),
      this._detectMalformedPacket.bind(this),
      this._detectICMPFlood.bind(this),
    ];
  }

  // ─── PUBLIC API ────────────────────────────────────────────────────────────

  /**
   * Analyse a single packet against all registered rules.
   * @param {object} packet
   * @returns {ThreatEvent[]}  zero or more events generated
   */
  analyse(packet) {
    this._updateWindow(packet);
    const events = [];
    for (const rule of this._rules) {
      const event = rule(packet);
      if (event) {
        this._record(event);
        events.push(event);
      }
    }
    return events;
  }

  /**
   * Returns threats sorted by severity then time (most recent first).
   * @returns {ThreatEvent[]}
   */
  getSorted() {
    return [...this.threats].sort((a, b) => {
      const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
      return sevDiff !== 0 ? sevDiff : b._ts - a._ts;
    });
  }

  /**
   * Returns only threats matching a given severity.
   */
  bySeverity(severity) {
    return this.threats.filter(t => t.severity === severity);
  }

  reset() {
    this.threats  = [];
    this._windows = {};
  }

  // ─── DETECTION RULES ───────────────────────────────────────────────────────

  _detectPortScan(packet) {
    const w = this._getWindow(packet.src);
    w.ports.add(packet.port);
    if (w.ports.size >= CONFIG.PORT_SCAN_THRESHOLD) {
      w.ports.clear(); // reset after firing
      return this._makeEvent('PORT_SCAN', packet.src);
    }
    return null;
  }

  _detectSynFlood(packet) {
    if (packet.flag !== 'SYN') return null;
    const w = this._getWindow(packet.src);
    w.synCount = (w.synCount ?? 0) + 1;
    if (w.synCount >= 30) {
      w.synCount = 0;
      return this._makeEvent('SYN_FLOOD', packet.src);
    }
    return null;
  }

  _detectBruteForce(packet) {
    if (![22, 21, 3389].includes(packet.port)) return null;
    const w = this._getWindow(packet.src);
    w.authFails = (w.authFails ?? 0) + 1;
    if (w.authFails >= CONFIG.BRUTE_FORCE_THRESHOLD) {
      w.authFails = 0;
      return this._makeEvent('BRUTE_FORCE', packet.src);
    }
    return null;
  }

  _detectDNSAmplification(packet) {
    if (packet.proto !== 'DNS') return null;
    // DNS responses are typically small; >512 bytes is suspicious
    if (packet.size > 512 && Math.random() < 0.3) {
      return this._makeEvent('DNS_AMPLIFICATION', packet.src);
    }
    return null;
  }

  _detectDataExfil(packet) {
    if (packet.size < CONFIG.EXFIL_SIZE_THRESHOLD) return null;
    const stdPorts = [80, 443, 20, 21, 22, 25];
    if (!stdPorts.includes(packet.port) && Math.random() < 0.4) {
      return this._makeEvent('DATA_EXFILTRATION', packet.src);
    }
    return null;
  }

  _detectMalformedPacket(packet) {
    // Size below minimum valid IP+TCP header (40B) is malformed
    if (packet.size < 40 && Math.random() < 0.5) {
      return this._makeEvent('MALFORMED_PACKET', packet.src);
    }
    return null;
  }

  _detectICMPFlood(packet) {
    if (packet.proto !== 'ICMP') return null;
    const w = this._getWindow(packet.src);
    w.icmpCount = (w.icmpCount ?? 0) + 1;
    if (w.icmpCount >= 20) {
      w.icmpCount = 0;
      return this._makeEvent('ICMP_FLOOD', packet.src);
    }
    return null;
  }

  // ─── HELPERS ───────────────────────────────────────────────────────────────

  _getWindow(ip) {
    if (!this._windows[ip]) {
      this._windows[ip] = {
        ports: new Set(),
        synCount:  0,
        authFails: 0,
        icmpCount: 0,
        lastReset: Date.now(),
      };
    }
    // Reset stale windows
    const w = this._windows[ip];
    if (Date.now() - w.lastReset > this._windowMs) {
      w.ports.clear();
      w.synCount = w.authFails = w.icmpCount = 0;
      w.lastReset = Date.now();
    }
    return w;
  }

  _updateWindow(packet) {
    this._getWindow(packet.src);
  }

  _makeEvent(signatureId, srcIP) {
    const sig = THREAT_SIGNATURES.find(s => s.id === signatureId);
    if (!sig) return null;
    return {
      ...sig,
      src:   srcIP,
      time:  timestampShort(),
      _ts:   Date.now(),
    };
  }

  _record(event) {
    this.threats.unshift(event);
    if (this.threats.length > CONFIG.MAX_THREATS_IN_PANEL) {
      this.threats.pop();
    }
  }
}

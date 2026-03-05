/**
 * packet_engine.js
 * NetWatch — Core packet generation, classification, and session management.
 *
 * In a production tool this module would interface with a WebSocket feed
 * from a native pcap listener (e.g. libpcap / Scapy).  Here it provides
 * a high-fidelity simulation suitable for demos and portfolio use.
 */

import { PROTOCOLS, TCP_FLAGS, WELL_KNOWN_PORTS, CONFIG, GEO_DB } from '../utils/constants.js';
import { randomIP, randInt, pick, timestamp } from '../utils/formatter.js';

/** @typedef {{ ip: string, geo: object, count: number, flagged: boolean }} IPEntry */
/** @typedef {{ id: number, time: string, src: string, dst: string, proto: string, port: number, size: number, flag: string, threat: boolean }} Packet */

export class PacketEngine {
  constructor() {
    /** @type {Packet[]} */
    this.packets = [];
    this.counter  = 0;
    this.totalBytes = 0;

    /** Pre-built IP pool — realistic stable set of hosts */
    /** @type {IPEntry[]} */
    this.ipPool = this._buildIPPool(20);
  }

  // ─── PUBLIC API ────────────────────────────────────────────────────────────

  /**
   * Generate a burst of packets (2–6 per call, mirroring real capture bursts).
   * @returns {Packet[]}
   */
  burst() {
    const count = randInt(CONFIG.PACKET_BURST_MIN, CONFIG.PACKET_BURST_MAX);
    const results = [];
    for (let i = 0; i < count; i++) {
      results.push(this._generateOne());
    }
    return results;
  }

  /**
   * Return packets matching a filter string (IP, port, protocol).
   * @param {string} query
   * @returns {Packet[]}
   */
  filter(query) {
    if (!query) return this.packets;
    const q = query.toLowerCase();
    return this.packets.filter(p =>
      p.src.includes(q)  ||
      p.dst.includes(q)  ||
      p.proto.toLowerCase().includes(q) ||
      String(p.port).includes(q)
    );
  }

  /**
   * Returns a summary stats object for the current session.
   * @returns {object}
   */
  sessionStats() {
    const flaggedIPs = this.ipPool.filter(e => e.flagged).length;
    return {
      totalPackets: this.counter,
      totalBytes:   this.totalBytes,
      uniqueIPs:    new Set(this.packets.map(p => p.src)).size,
      flaggedIPs,
      protocolBreakdown: this._protocolBreakdown(),
    };
  }

  /**
   * Resets the engine state (new session).
   */
  reset() {
    this.packets    = [];
    this.counter    = 0;
    this.totalBytes = 0;
    this.ipPool     = this._buildIPPool(20);
  }

  /**
   * Export current packets to a JSON-serialisable array.
   * @returns {Packet[]}
   */
  export() {
    return [...this.packets];
  }

  // ─── PRIVATE ───────────────────────────────────────────────────────────────

  _generateOne() {
    const src   = pick(this.ipPool);
    const dst   = pick(this.ipPool);
    const proto = pick(PROTOCOLS);
    const size  = randInt(40, 1500);
    const port  = this._pickPort(proto);
    const flag  = Math.random() < 0.6 ? pick(TCP_FLAGS) : '';
    const threat = src.flagged && Math.random() < 0.1;

    src.count++;
    this.totalBytes += size;
    this.counter++;

    const pkt = {
      id:     this.counter,
      time:   timestamp(),
      src:    src.ip,
      dst:    dst.ip,
      proto,
      port,
      size,
      flag,
      threat,
      service: WELL_KNOWN_PORTS[port] ?? 'UNKNOWN',
      srcGeo: src.geo,
    };

    // Keep a rolling window to avoid unbounded memory
    this.packets.push(pkt);
    if (this.packets.length > CONFIG.MAX_PACKETS_IN_TABLE * 4) {
      this.packets.shift();
    }

    return pkt;
  }

  _pickPort(proto) {
    const portsByProto = {
      DNS:   [53],
      HTTP:  [80, 8080],
      HTTPS: [443, 8443],
      FTP:   [20, 21],
      SSH:   [22],
    };
    if (portsByProto[proto]) return pick(portsByProto[proto]);
    const common = Object.keys(WELL_KNOWN_PORTS).map(Number);
    return Math.random() < 0.7 ? pick(common) : randInt(1024, 65535);
  }

  _buildIPPool(size) {
    return Array.from({ length: size }, () => ({
      ip:      randomIP(),
      geo:     pick(GEO_DB),
      count:   0,
      flagged: Math.random() < 0.15,
    }));
  }

  _protocolBreakdown() {
    const counts = {};
    PROTOCOLS.forEach(p => { counts[p] = 0; });
    this.packets.forEach(pkt => { counts[pkt.proto] = (counts[pkt.proto] ?? 0) + 1; });
    return counts;
  }
}

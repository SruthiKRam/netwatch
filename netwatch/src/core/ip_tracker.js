/**
 * ip_tracker.js
 * NetWatch — IP reputation tracking, geo mapping, and flagging.
 */

export class IPTracker {
  constructor() {
    /** @type {Map<string, object>} */
    this._db = new Map();

    // Simulated blocklist — in production, integrate AbuseIPDB / Shodan / VirusTotal
    this._blocklist = new Set([
      '192.168.0.0', '10.0.0.1', // placeholder known-bad IPs
    ]);
  }

  // ─── PUBLIC API ────────────────────────────────────────────────────────────

  /**
   * Record a packet from this IP.
   * @param {object} packet
   */
  track(packet) {
    const key = packet.src;
    if (!this._db.has(key)) {
      this._db.set(key, {
        ip:         key,
        geo:        packet.srcGeo ?? { flag: '🌐', country: 'Unknown', region: 'N/A' },
        count:      0,
        bytes:      0,
        ports:      new Set(),
        protocols:  new Set(),
        firstSeen:  packet.time,
        lastSeen:   packet.time,
        flagged:    this._blocklist.has(key) || (packet.threat ?? false),
        threatCount: 0,
      });
    }

    const entry = this._db.get(key);
    entry.count++;
    entry.bytes    += packet.size ?? 0;
    entry.ports.add(packet.port);
    entry.protocols.add(packet.proto);
    entry.lastSeen = packet.time;

    if (packet.threat) {
      entry.flagged = true;
      entry.threatCount++;
    }
  }

  /**
   * Returns top N IPs by packet count.
   * @param {number} n
   * @returns {object[]}
   */
  topIPs(n = 8) {
    return [...this._db.values()]
      .sort((a, b) => b.count - a.count)
      .slice(0, n)
      .map(e => ({ ...e, ports: [...e.ports], protocols: [...e.protocols] }));
  }

  /**
   * Returns all flagged/suspicious IPs.
   * @returns {object[]}
   */
  flaggedIPs() {
    return [...this._db.values()].filter(e => e.flagged);
  }

  /**
   * Looks up a single IP entry.
   * @param {string} ip
   * @returns {object|null}
   */
  lookup(ip) {
    return this._db.get(ip) ?? null;
  }

  /**
   * Total unique IPs seen this session.
   */
  get uniqueCount() {
    return this._db.size;
  }

  /**
   * Mark an IP as flagged manually (e.g. from analyst action).
   */
  flag(ip) {
    const entry = this._db.get(ip);
    if (entry) entry.flagged = true;
  }

  reset() {
    this._db.clear();
  }
}

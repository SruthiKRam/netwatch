/**
 * test_threat_detector.js
 * NetWatch — Unit tests for the ThreatDetector engine.
 * Run with: node tests/test_threat_detector.js
 */

// Minimal assert shim (no test framework dependency)
let passed = 0, failed = 0;

function assert(condition, message) {
  if (condition) {
    console.log(`  ✅  PASS: ${message}`);
    passed++;
  } else {
    console.error(`  ❌  FAIL: ${message}`);
    failed++;
  }
}

function section(name) {
  console.log(`\n── ${name} ${'─'.repeat(40 - name.length)}`);
}

// ── Inline the classes so this file runs standalone (no bundler) ─────────────

const CONFIG = {
  MAX_THREATS_IN_PANEL: 20,
  PORT_SCAN_THRESHOLD:  15,
  BRUTE_FORCE_THRESHOLD: 10,
  EXFIL_SIZE_THRESHOLD: 512_000,
};

const THREAT_SIGNATURES = [
  { id:'PORT_SCAN',         name:'Port Scan Detected',        severity:'critical' },
  { id:'SYN_FLOOD',         name:'SYN Flood',                 severity:'critical' },
  { id:'BRUTE_FORCE',       name:'Brute Force Attempt',       severity:'high'     },
  { id:'DNS_AMPLIFICATION', name:'DNS Amplification',         severity:'high'     },
  { id:'DATA_EXFILTRATION', name:'Data Exfiltration Attempt', severity:'critical' },
  { id:'MALFORMED_PACKET',  name:'Malformed Packet',          severity:'low'      },
  { id:'ICMP_FLOOD',        name:'ICMP Flood',                severity:'medium'   },
];

const SEVERITY_ORDER = { critical:0, high:1, medium:2, low:3 };

class ThreatDetector {
  constructor() {
    this.threats  = [];
    this._windows = {};
    this._windowMs = 10_000;
    this._rules = [
      this._detectPortScan.bind(this),
      this._detectSynFlood.bind(this),
      this._detectBruteForce.bind(this),
      this._detectMalformedPacket.bind(this),
      this._detectICMPFlood.bind(this),
    ];
  }
  analyse(packet) {
    this._updateWindow(packet);
    const events = [];
    for (const rule of this._rules) {
      const ev = rule(packet);
      if (ev) { this._record(ev); events.push(ev); }
    }
    return events;
  }
  getSorted() {
    return [...this.threats].sort((a,b) => SEVERITY_ORDER[a.severity]-SEVERITY_ORDER[b.severity]);
  }
  bySeverity(s) { return this.threats.filter(t=>t.severity===s); }
  reset() { this.threats=[]; this._windows={}; }
  _detectPortScan(p) {
    const w=this._getWindow(p.src); w.ports.add(p.port);
    if(w.ports.size>=CONFIG.PORT_SCAN_THRESHOLD){ w.ports.clear(); return this._makeEvent('PORT_SCAN',p.src); }
    return null;
  }
  _detectSynFlood(p) {
    if(p.flag!=='SYN') return null;
    const w=this._getWindow(p.src); w.synCount=(w.synCount??0)+1;
    if(w.synCount>=30){ w.synCount=0; return this._makeEvent('SYN_FLOOD',p.src); } return null;
  }
  _detectBruteForce(p) {
    if(![22,21,3389].includes(p.port)) return null;
    const w=this._getWindow(p.src); w.authFails=(w.authFails??0)+1;
    if(w.authFails>=CONFIG.BRUTE_FORCE_THRESHOLD){ w.authFails=0; return this._makeEvent('BRUTE_FORCE',p.src); } return null;
  }
  _detectMalformedPacket(p) { return p.size<40?this._makeEvent('MALFORMED_PACKET',p.src):null; }
  _detectICMPFlood(p) {
    if(p.proto!=='ICMP') return null;
    const w=this._getWindow(p.src); w.icmpCount=(w.icmpCount??0)+1;
    if(w.icmpCount>=20){ w.icmpCount=0; return this._makeEvent('ICMP_FLOOD',p.src); } return null;
  }
  _getWindow(ip) {
    if(!this._windows[ip]) this._windows[ip]={ports:new Set(),synCount:0,authFails:0,icmpCount:0,lastReset:Date.now()};
    return this._windows[ip];
  }
  _updateWindow(p) { this._getWindow(p.src); }
  _makeEvent(id, src) {
    const sig=THREAT_SIGNATURES.find(s=>s.id===id); if(!sig) return null;
    return {...sig, src, time:'00:00:00', _ts:Date.now()};
  }
  _record(ev) { this.threats.unshift(ev); if(this.threats.length>CONFIG.MAX_THREATS_IN_PANEL) this.threats.pop(); }
}

// ── Test Suites ───────────────────────────────────────────────────────────────

const makePacket = (overrides={}) => ({
  src:'1.2.3.4', dst:'5.6.7.8', proto:'TCP',
  port:80, size:500, flag:'', ...overrides
});

const detector = new ThreatDetector();

section('Port Scan Detection');
{
  detector.reset();
  for (let i = 0; i < CONFIG.PORT_SCAN_THRESHOLD - 1; i++) {
    const events = detector.analyse(makePacket({ port: 1000 + i }));
    assert(events.length === 0, `No alert before threshold (packet ${i+1})`);
  }
  const events = detector.analyse(makePacket({ port: 2000 }));
  assert(events.length === 1, 'Alert fires exactly at threshold');
  assert(events[0].id === 'PORT_SCAN', 'Alert type is PORT_SCAN');
  assert(events[0].severity === 'critical', 'Severity is critical');
}

section('SYN Flood Detection');
{
  detector.reset();
  for (let i = 0; i < 29; i++) {
    const events = detector.analyse(makePacket({ flag:'SYN' }));
    assert(events.length === 0, `No flood alert at packet ${i+1}/29`);
  }
  const events = detector.analyse(makePacket({ flag:'SYN' }));
  assert(events.length === 1, 'SYN flood fires at 30 SYN packets');
  assert(events[0].id === 'SYN_FLOOD', 'Correct signature ID');
}

section('Brute Force Detection');
{
  detector.reset();
  for (let i = 0; i < CONFIG.BRUTE_FORCE_THRESHOLD - 1; i++) {
    const events = detector.analyse(makePacket({ port:22 }));
    assert(events.length === 0, `No brute force at attempt ${i+1}`);
  }
  const events = detector.analyse(makePacket({ port:22 }));
  assert(events.length === 1, 'Brute force fires at threshold');
  assert(events[0].id === 'BRUTE_FORCE', 'Correct signature ID');
  assert(events[0].severity === 'high', 'Severity is high');
}

section('Malformed Packet Detection');
{
  detector.reset();
  const events = detector.analyse(makePacket({ size:20 }));
  assert(events.length === 1, 'Malformed packet detected when size < 40');
  assert(events[0].id === 'MALFORMED_PACKET', 'Correct signature ID');
  assert(events[0].severity === 'low', 'Severity is low');
}

section('ICMP Flood Detection');
{
  detector.reset();
  for (let i = 0; i < 19; i++) {
    detector.analyse(makePacket({ proto:'ICMP' }));
  }
  const events = detector.analyse(makePacket({ proto:'ICMP' }));
  assert(events.length === 1, 'ICMP flood detected at 20 packets');
  assert(events[0].id === 'ICMP_FLOOD', 'Correct signature ID');
}

section('getSorted() ordering');
{
  detector.reset();
  // Inject a low then a critical threat manually
  detector._record(detector._makeEvent('MALFORMED_PACKET', '9.9.9.9'));
  detector._record(detector._makeEvent('PORT_SCAN',        '8.8.8.8'));
  const sorted = detector.getSorted();
  assert(sorted[0].severity === 'critical', 'Critical threat sorts first');
  assert(sorted[1].severity === 'low',      'Low threat sorts last');
}

section('Threat cap at MAX_THREATS_IN_PANEL');
{
  detector.reset();
  for (let i = 0; i < CONFIG.MAX_THREATS_IN_PANEL + 5; i++) {
    detector._record(detector._makeEvent('MALFORMED_PACKET', `${i}.0.0.1`));
  }
  assert(detector.threats.length === CONFIG.MAX_THREATS_IN_PANEL,
    `Threats capped at ${CONFIG.MAX_THREATS_IN_PANEL}`);
}

// ── Summary ───────────────────────────────────────────────────────────────────

console.log('\n' + '═'.repeat(44));
console.log(`  Results: ${passed} passed, ${failed} failed`);
console.log('═'.repeat(44));
process.exit(failed > 0 ? 1 : 0);

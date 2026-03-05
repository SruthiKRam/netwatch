/**
 * constants.js
 * NetWatch — Protocol definitions, threat signatures, and configuration constants.
 */

export const PROTOCOLS = ['TCP', 'UDP', 'ICMP', 'DNS', 'HTTP', 'HTTPS'];

export const TCP_FLAGS = ['SYN', 'ACK', 'FIN', 'RST', 'PSH', 'URG', 'SYN-ACK'];

export const WELL_KNOWN_PORTS = {
  20:  'FTP-DATA',
  21:  'FTP',
  22:  'SSH',
  23:  'TELNET',
  25:  'SMTP',
  53:  'DNS',
  80:  'HTTP',
  110: 'POP3',
  139: 'NetBIOS',
  143: 'IMAP',
  443: 'HTTPS',
  445: 'SMB',
  3306:'MySQL',
  3389:'RDP',
  5432:'PostgreSQL',
  6379:'Redis',
  8080:'HTTP-ALT',
  8443:'HTTPS-ALT',
  27017:'MongoDB',
};

export const PROTOCOL_COLORS = {
  TCP:   { bg: 'rgba(0,212,255,0.12)',   text: '#00d4ff' },
  UDP:   { bg: 'rgba(46,213,115,0.12)',  text: '#2ed573' },
  ICMP:  { bg: 'rgba(255,165,2,0.12)',   text: '#ffa502' },
  DNS:   { bg: 'rgba(150,100,255,0.15)', text: '#a78bfa' },
  HTTP:  { bg: 'rgba(255,71,87,0.12)',   text: '#ff4757' },
  HTTPS: { bg: 'rgba(46,213,115,0.12)',  text: '#2ed573' },
};

export const THREAT_SIGNATURES = [
  {
    id:          'PORT_SCAN',
    name:        'Port Scan Detected',
    severity:    'critical',
    description: 'Single source IP probing more than 15 unique ports within a 10-second window.',
    mitigation:  'Block source IP at firewall. Log for forensic review.',
  },
  {
    id:          'SYN_FLOOD',
    name:        'SYN Flood',
    severity:    'critical',
    description: 'High volume of TCP SYN packets without completing the three-way handshake.',
    mitigation:  'Enable SYN cookies. Rate-limit inbound SYN packets.',
  },
  {
    id:          'BRUTE_FORCE',
    name:        'Brute Force Attempt',
    severity:    'high',
    description: 'More than 10 failed authentication attempts on SSH (port 22) or FTP (port 21) in 30 seconds.',
    mitigation:  'Enable account lockout. Use fail2ban. Enforce MFA.',
  },
  {
    id:          'DNS_AMPLIFICATION',
    name:        'DNS Amplification',
    severity:    'high',
    description: 'Unusually large DNS response packets indicative of reflection/amplification DDoS.',
    mitigation:  'Restrict open DNS resolvers. Rate-limit DNS responses.',
  },
  {
    id:          'DATA_EXFILTRATION',
    name:        'Data Exfiltration Attempt',
    severity:    'critical',
    description: 'Large outbound payload (>500KB) on a non-standard port to an external IP.',
    mitigation:  'Isolate host immediately. Inspect outbound traffic rules.',
  },
  {
    id:          'SQL_INJECTION',
    name:        'SQL Injection Payload',
    severity:    'high',
    description: 'HTTP packet payload contains SQL keywords (SELECT, UNION, DROP, INSERT, --).',
    mitigation:  'Sanitize all inputs. Use parameterized queries. Deploy WAF.',
  },
  {
    id:          'ICMP_FLOOD',
    name:        'ICMP Flood',
    severity:    'medium',
    description: 'Excessive ICMP echo request packets from a single source.',
    mitigation:  'Rate-limit ICMP at perimeter. Block offending source.',
  },
  {
    id:          'MALFORMED_PACKET',
    name:        'Malformed Packet',
    severity:    'low',
    description: 'Packet with invalid or inconsistent header fields.',
    mitigation:  'Drop packet. Monitor for repeated occurrences.',
  },
];

export const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

export const GEO_DB = [
  { flag: '🇺🇸', country: 'United States', region: 'NA' },
  { flag: '🇨🇳', country: 'China',         region: 'APAC' },
  { flag: '🇩🇪', country: 'Germany',       region: 'EU' },
  { flag: '🇬🇧', country: 'United Kingdom',region: 'EU' },
  { flag: '🇷🇺', country: 'Russia',        region: 'EU/APAC' },
  { flag: '🇮🇳', country: 'India',         region: 'APAC' },
  { flag: '🇧🇷', country: 'Brazil',        region: 'SA' },
  { flag: '🇳🇱', country: 'Netherlands',   region: 'EU' },
  { flag: '🇯🇵', country: 'Japan',         region: 'APAC' },
  { flag: '🇰🇷', country: 'South Korea',   region: 'APAC' },
];

export const CONFIG = {
  MAX_PACKETS_IN_TABLE:    80,
  MAX_THREATS_IN_PANEL:    20,
  BW_HISTORY_SECONDS:      30,
  PACKET_BURST_MIN:         2,
  PACKET_BURST_MAX:         6,
  TICK_INTERVAL_MS:       200,
  STATS_UPDATE_EVERY_N:     5,
  THREAT_UPDATE_EVERY_N:   10,
  PORT_SCAN_THRESHOLD:     15,
  BRUTE_FORCE_THRESHOLD:   10,
  EXFIL_SIZE_THRESHOLD:  512000,
};

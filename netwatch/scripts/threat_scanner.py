#!/usr/bin/env python3
"""
threat_scanner.py
NetWatch — Offline threat analysis for captured packet logs.

Reads a JSON packet log (from packet_simulator.py) and applies
rule-based detection to produce a threat report.

Usage:
    python3 scripts/threat_scanner.py --input session.json
    python3 scripts/threat_scanner.py --input session.json --report threats.txt
"""

import argparse
import json
import sys
from collections import defaultdict
from datetime import datetime


# ── Thresholds ───────────────────────────────────────────────────────────────

PORT_SCAN_THRESHOLD   = 15   # unique ports from 1 IP → port scan
SYN_FLOOD_THRESHOLD   = 30   # SYN packets from 1 IP
BRUTE_FORCE_THRESHOLD = 10   # auth-port packets from 1 IP
AUTH_PORTS            = {22, 21, 3389, 23}
DNS_SIZE_THRESHOLD    = 512  # bytes
EXFIL_SIZE_THRESHOLD  = 512_000  # bytes
STANDARD_PORTS        = {80, 443, 20, 21, 22, 25, 53}


# ── Detection Rules ───────────────────────────────────────────────────────────

def detect_threats(packets: list) -> list:
    """Run all detection rules over a packet list and return threat events."""

    # Per-IP counters
    ports_per_ip    = defaultdict(set)
    syn_per_ip      = defaultdict(int)
    auth_per_ip     = defaultdict(int)
    icmp_per_ip     = defaultdict(int)

    threats = []

    for pkt in packets:
        src   = pkt.get('src', '')
        proto = pkt.get('protocol', '')
        port  = int(pkt.get('port', 0))
        size  = int(pkt.get('size', 0))
        flag  = pkt.get('flag', '')
        ts    = pkt.get('time', '')

        # ── Port Scan ──
        ports_per_ip[src].add(port)
        if len(ports_per_ip[src]) >= PORT_SCAN_THRESHOLD:
            threats.append(_event('PORT_SCAN', src, ts, 'critical',
                f'Probed {len(ports_per_ip[src])} unique ports'))
            ports_per_ip[src].clear()

        # ── SYN Flood ──
        if flag == 'SYN':
            syn_per_ip[src] += 1
            if syn_per_ip[src] >= SYN_FLOOD_THRESHOLD:
                threats.append(_event('SYN_FLOOD', src, ts, 'critical',
                    f'{syn_per_ip[src]} SYN packets without handshake'))
                syn_per_ip[src] = 0

        # ── Brute Force ──
        if port in AUTH_PORTS:
            auth_per_ip[src] += 1
            if auth_per_ip[src] >= BRUTE_FORCE_THRESHOLD:
                threats.append(_event('BRUTE_FORCE', src, ts, 'high',
                    f'{auth_per_ip[src]} attempts on port {port}'))
                auth_per_ip[src] = 0

        # ── DNS Amplification ──
        if proto == 'DNS' and size > DNS_SIZE_THRESHOLD:
            threats.append(_event('DNS_AMPLIFICATION', src, ts, 'high',
                f'Oversized DNS packet: {size}B'))

        # ── Data Exfiltration ──
        if size > EXFIL_SIZE_THRESHOLD and port not in STANDARD_PORTS:
            threats.append(_event('DATA_EXFILTRATION', src, ts, 'critical',
                f'{size}B outbound on non-standard port {port}'))

        # ── ICMP Flood ──
        if proto == 'ICMP':
            icmp_per_ip[src] += 1
            if icmp_per_ip[src] >= 20:
                threats.append(_event('ICMP_FLOOD', src, ts, 'medium',
                    f'{icmp_per_ip[src]} ICMP packets'))
                icmp_per_ip[src] = 0

        # ── Malformed Packet ──
        if size < 40:
            threats.append(_event('MALFORMED_PACKET', src, ts, 'low',
                f'Packet size {size}B below minimum valid header size'))

    return threats


def _event(sig_id, src, ts, severity, detail):
    return {
        'signature': sig_id,
        'src':       src,
        'time':      ts,
        'severity':  severity,
        'detail':    detail,
    }


# ── Reporting ─────────────────────────────────────────────────────────────────

def print_report(packets, threats, report_file=None):
    lines = []
    lines.append('=' * 60)
    lines.append('  NetWatch — Threat Analysis Report')
    lines.append(f'  Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}')
    lines.append('=' * 60)
    lines.append(f'  Total Packets Analysed : {len(packets)}')
    lines.append(f'  Threats Detected       : {len(threats)}')

    sev_counts = defaultdict(int)
    for t in threats:
        sev_counts[t['severity']] += 1
    for sev in ('critical', 'high', 'medium', 'low'):
        if sev_counts[sev]:
            lines.append(f'  {sev.capitalize():<10}: {sev_counts[sev]}')

    lines.append('')

    if not threats:
        lines.append('  ✅  No threats detected.')
    else:
        for i, t in enumerate(threats, 1):
            lines.append(f'[{i:03d}] [{t["severity"].upper():8}] {t["signature"]}')
            lines.append(f'      SRC  : {t["src"]}')
            lines.append(f'      TIME : {t["time"]}')
            lines.append(f'      INFO : {t["detail"]}')
            lines.append('')

    lines.append('=' * 60)
    output = '\n'.join(lines)

    if report_file:
        with open(report_file, 'w') as f:
            f.write(output)
        print(f'[NetWatch] Report written → {report_file}', file=sys.stderr)
    else:
        print(output)


# ── Entry Point ───────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description='NetWatch Offline Threat Scanner')
    parser.add_argument('--input',  required=True, help='JSON packet log file')
    parser.add_argument('--report', default=None,  help='Output report file (default: stdout)')
    args = parser.parse_args()

    with open(args.input) as f:
        packets = json.load(f)

    print(f'[NetWatch] Scanning {len(packets)} packets...', file=sys.stderr)
    threats = detect_threats(packets)
    print_report(packets, threats, args.report)


if __name__ == '__main__':
    main()

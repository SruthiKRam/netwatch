#!/usr/bin/env python3
"""
packet_simulator.py
NetWatch — Synthetic network packet generator.

Simulates realistic pcap-style traffic and outputs JSON.
In production, replace with Scapy live capture or a pcap file reader.

Usage:
    python3 scripts/packet_simulator.py
    python3 scripts/packet_simulator.py --rate 50 --duration 60 --output session.json
"""

import argparse
import json
import random
import time
import sys
from datetime import datetime


# ── Configuration ────────────────────────────────────────────────────────────

PROTOCOLS   = ['TCP', 'UDP', 'ICMP', 'DNS', 'HTTP', 'HTTPS']
TCP_FLAGS   = ['SYN', 'ACK', 'FIN', 'RST', 'PSH', 'SYN-ACK', '']
WELL_KNOWN_PORTS = [20, 21, 22, 23, 25, 53, 80, 110, 139, 143,
                    443, 445, 3306, 3389, 5432, 8080, 8443]

GEO_DB = [
    {'flag': '🇺🇸', 'country': 'United States'},
    {'flag': '🇨🇳', 'country': 'China'},
    {'flag': '🇩🇪', 'country': 'Germany'},
    {'flag': '🇬🇧', 'country': 'United Kingdom'},
    {'flag': '🇷🇺', 'country': 'Russia'},
    {'flag': '🇮🇳', 'country': 'India'},
    {'flag': '🇧🇷', 'country': 'Brazil'},
    {'flag': '🇳🇱', 'country': 'Netherlands'},
]


# ── Helpers ──────────────────────────────────────────────────────────────────

def random_ip() -> str:
    """Generate a random, non-reserved IPv4 address (excludes loopback 127.x)."""
    first = random.randint(1, 223)
    while first == 127:
        first = random.randint(1, 223)
    return f"{first}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"


def now_ts() -> str:
    return datetime.now().strftime('%H:%M:%S.') + f"{datetime.now().microsecond // 1000:03d}"


def build_ip_pool(size: int = 20) -> list:
    return [
        {
            'ip':      random_ip(),
            'geo':     random.choice(GEO_DB),
            'flagged': random.random() < 0.15,
        }
        for _ in range(size)
    ]


def generate_packet(pool: list, counter: int) -> dict:
    src   = random.choice(pool)
    dst   = random.choice(pool)
    proto = random.choice(PROTOCOLS)
    size  = random.randint(40, 1500)
    port  = random.choice(WELL_KNOWN_PORTS) if random.random() < 0.7 else random.randint(1024, 65535)
    flag  = random.choice(TCP_FLAGS)
    threat = src['flagged'] and random.random() < 0.10

    return {
        'id':       counter,
        'time':     now_ts(),
        'src':      src['ip'],
        'dst':      dst['ip'],
        'src_geo':  src['geo'],
        'protocol': proto,
        'port':     port,
        'size':     size,
        'flag':     flag,
        'threat':   threat,
    }


# ── Main ─────────────────────────────────────────────────────────────────────

def simulate(rate: int, duration: int, output: str | None) -> None:
    """
    Run the simulation.

    :param rate:     Packets per second to generate
    :param duration: Total seconds to run (0 = infinite)
    :param output:   File path for JSON output (None = stdout)
    """
    pool     = build_ip_pool(20)
    packets  = []
    counter  = 0
    start    = time.time()
    interval = 1.0 / rate

    print(f"[NetWatch Simulator] Starting — {rate} pkt/s"
          + (f" for {duration}s" if duration else " (Ctrl+C to stop)"),
          file=sys.stderr)

    try:
        while True:
            if duration and (time.time() - start) >= duration:
                break

            pkt = generate_packet(pool, counter + 1)
            counter += 1
            packets.append(pkt)

            # Live stdout mode
            if not output:
                print(json.dumps(pkt))
                sys.stdout.flush()

            time.sleep(interval)

    except KeyboardInterrupt:
        print("\n[NetWatch Simulator] Interrupted.", file=sys.stderr)

    if output:
        with open(output, 'w') as f:
            json.dump(packets, f, indent=2)
        print(f"[NetWatch Simulator] Wrote {counter} packets → {output}", file=sys.stderr)
    else:
        print(f"[NetWatch Simulator] Done. {counter} packets generated.", file=sys.stderr)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description='NetWatch Packet Simulator')
    parser.add_argument('--rate',     type=int, default=10,   help='Packets per second (default: 10)')
    parser.add_argument('--duration', type=int, default=0,    help='Seconds to run, 0=infinite (default: 0)')
    parser.add_argument('--output',   type=str, default=None, help='Output JSON file (default: stdout)')
    return parser.parse_args()


if __name__ == '__main__':
    args = parse_args()
    simulate(args.rate, args.duration, args.output)

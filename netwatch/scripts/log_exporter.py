#!/usr/bin/env python3
"""
log_exporter.py
NetWatch — Export captured session data to JSON or CSV.

Usage:
    python3 scripts/log_exporter.py --input session.json --format csv --output report.csv
    python3 scripts/log_exporter.py --input session.json --format json --output clean.json
    python3 scripts/log_exporter.py --input session.json --format csv  # stdout
"""

import argparse
import csv
import json
import sys
from io import StringIO


FIELDS = ['id', 'time', 'src', 'dst', 'protocol', 'port', 'size', 'flag', 'threat']


def export_csv(packets: list, output_path: str | None) -> None:
    buf = StringIO()
    writer = csv.DictWriter(buf, fieldnames=FIELDS, extrasaction='ignore')
    writer.writeheader()
    for pkt in packets:
        writer.writerow(pkt)

    content = buf.getvalue()
    if output_path:
        with open(output_path, 'w', newline='') as f:
            f.write(content)
        print(f'[NetWatch] CSV written → {output_path}  ({len(packets)} rows)', file=sys.stderr)
    else:
        print(content, end='')


def export_json(packets: list, output_path: str | None) -> None:
    clean = [{k: p[k] for k in FIELDS if k in p} for p in packets]
    content = json.dumps(clean, indent=2)
    if output_path:
        with open(output_path, 'w') as f:
            f.write(content)
        print(f'[NetWatch] JSON written → {output_path}  ({len(packets)} records)', file=sys.stderr)
    else:
        print(content)


def main():
    parser = argparse.ArgumentParser(description='NetWatch Log Exporter')
    parser.add_argument('--input',  required=True, help='Input JSON session file')
    parser.add_argument('--format', choices=['json', 'csv'], default='csv', help='Output format')
    parser.add_argument('--output', default=None, help='Output file (default: stdout)')
    args = parser.parse_args()

    with open(args.input) as f:
        packets = json.load(f)

    print(f'[NetWatch] Exporting {len(packets)} packets as {args.format.upper()}...', file=sys.stderr)

    if args.format == 'csv':
        export_csv(packets, args.output)
    else:
        export_json(packets, args.output)


if __name__ == '__main__':
    main()

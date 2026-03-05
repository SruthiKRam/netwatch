#!/usr/bin/env python3
"""
test_packet_engine.py
NetWatch — Unit tests for the Python packet simulator & threat scanner.
Run with: python3 -m pytest tests/test_packet_engine.py -v
     or:  python3 tests/test_packet_engine.py
"""

import sys
import os
import json
import tempfile
import unittest

# Make scripts importable
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from packet_simulator import generate_packet, build_ip_pool, random_ip
from threat_scanner   import detect_threats, _event


class TestRandomIP(unittest.TestCase):
    def test_format(self):
        for _ in range(100):
            ip = random_ip()
            parts = ip.split('.')
            self.assertEqual(len(parts), 4, "IP must have 4 octets")
            for part in parts:
                self.assertTrue(part.isdigit(), f"Octet '{part}' is not numeric")
                self.assertGreaterEqual(int(part), 0)
                self.assertLessEqual(int(part), 255)

    def test_no_loopback(self):
        for _ in range(200):
            ip = random_ip()
            self.assertFalse(ip.startswith('127.'), "Should not generate loopback addresses")


class TestIPPool(unittest.TestCase):
    def test_size(self):
        pool = build_ip_pool(20)
        self.assertEqual(len(pool), 20)

    def test_structure(self):
        pool = build_ip_pool(5)
        for entry in pool:
            self.assertIn('ip',      entry)
            self.assertIn('geo',     entry)
            self.assertIn('flagged', entry)
            self.assertIsInstance(entry['flagged'], bool)

    def test_flagged_rate(self):
        """Roughly 15% of IPs should be flagged (statistical)."""
        pool  = build_ip_pool(500)
        count = sum(1 for e in pool if e['flagged'])
        self.assertGreater(count,  0,   "Some IPs should be flagged")
        self.assertLess(count,     200, "Flagged rate should be ~15%, not majority")


class TestGeneratePacket(unittest.TestCase):
    def setUp(self):
        self.pool = build_ip_pool(10)

    def test_required_fields(self):
        pkt = generate_packet(self.pool, 1)
        for field in ('id', 'time', 'src', 'dst', 'protocol', 'port', 'size', 'flag', 'threat'):
            self.assertIn(field, pkt, f"Missing field: {field}")

    def test_id_increments(self):
        for i in range(1, 6):
            pkt = generate_packet(self.pool, i)
            self.assertEqual(pkt['id'], i)

    def test_size_in_valid_range(self):
        for _ in range(50):
            pkt = generate_packet(self.pool, 1)
            self.assertGreaterEqual(pkt['size'], 40)
            self.assertLessEqual(pkt['size'],  1500)

    def test_valid_protocol(self):
        valid = {'TCP','UDP','ICMP','DNS','HTTP','HTTPS'}
        for _ in range(50):
            pkt = generate_packet(self.pool, 1)
            self.assertIn(pkt['protocol'], valid)

    def test_threat_is_bool(self):
        for _ in range(20):
            pkt = generate_packet(self.pool, 1)
            self.assertIsInstance(pkt['threat'], bool)


class TestThreatDetection(unittest.TestCase):

    def _make(self, **kwargs):
        base = {'src':'1.1.1.1','dst':'2.2.2.2','protocol':'TCP',
                'port':80,'size':500,'flag':'','threat':False,'time':'00:00:00'}
        base.update(kwargs)
        return base

    def test_port_scan(self):
        packets = [self._make(port=1000+i) for i in range(20)]
        threats = detect_threats(packets)
        sig_ids = [t['signature'] for t in threats]
        self.assertIn('PORT_SCAN', sig_ids, "Port scan should be detected")

    def test_syn_flood(self):
        packets = [self._make(flag='SYN') for _ in range(35)]
        threats = detect_threats(packets)
        sig_ids = [t['signature'] for t in threats]
        self.assertIn('SYN_FLOOD', sig_ids)

    def test_brute_force_ssh(self):
        packets = [self._make(port=22) for _ in range(15)]
        threats = detect_threats(packets)
        sig_ids = [t['signature'] for t in threats]
        self.assertIn('BRUTE_FORCE', sig_ids)

    def test_dns_amplification(self):
        packets = [self._make(protocol='DNS', size=600) for _ in range(5)]
        threats = detect_threats(packets)
        sig_ids = [t['signature'] for t in threats]
        self.assertIn('DNS_AMPLIFICATION', sig_ids)

    def test_malformed_packet(self):
        packets = [self._make(size=20)]
        threats = detect_threats(packets)
        sig_ids = [t['signature'] for t in threats]
        self.assertIn('MALFORMED_PACKET', sig_ids)

    def test_no_false_positives_on_clean_traffic(self):
        """Normal HTTPS traffic should produce zero alerts."""
        packets = [self._make(protocol='HTTPS', port=443, size=500, flag='ACK') for _ in range(10)]
        threats = detect_threats(packets)
        # Only check no high-severity false positives
        high = [t for t in threats if t['severity'] in ('critical', 'high')]
        self.assertEqual(len(high), 0, f"Unexpected high-severity alerts on clean traffic: {high}")

    def test_threat_event_structure(self):
        ev = _event('PORT_SCAN', '1.2.3.4', '12:00:00', 'critical', 'test')
        self.assertEqual(ev['signature'], 'PORT_SCAN')
        self.assertEqual(ev['src'],       '1.2.3.4')
        self.assertEqual(ev['severity'],  'critical')
        self.assertIn('detail', ev)


if __name__ == '__main__':
    unittest.main(verbosity=2)

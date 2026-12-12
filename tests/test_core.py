#Creazione del dominio di test example.com
import unittest

from scanner import ScanError, compare_snapshots, normalize_domain


class NormalizeDomainTests(unittest.TestCase):
    def test_domain_and_url_are_normalized(self):
        self.assertEqual(normalize_domain(" HTTPS://Example.COM/ "), "example.com")

    def test_path_is_rejected(self):
        with self.assertRaises(ScanError):
            normalize_domain("https://example.com/path")

    def test_ip_literal_is_rejected(self):
        with self.assertRaises(ScanError):
            normalize_domain("https://8.8.8.8")


class DriftComparisonTests(unittest.TestCase):
    def test_header_removal_is_reported_as_high(self):
        baseline = {"observations": {
            "http.header.content-security-policy": {"state": "present", "value": "default-src 'self'"}
        }}
        current = {"observations": {
            "http.header.content-security-policy": {"state": "absent", "value": None}
        }}
        changes, comparable = compare_snapshots(baseline, current)
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0]["severity"], "high")
        self.assertIn("http.header.content-security-policy", comparable)

    def test_error_does_not_become_a_false_drift(self):
        baseline = {"observations": {
            "dns.MX": {"state": "present", "value": ["10 mail.example.com"]}
        }}
        current = {"observations": {
            "dns.MX": {"state": "error", "value": None}
        }}
        changes, comparable = compare_snapshots(baseline, current)
        self.assertEqual(changes, [])
        self.assertNotIn("dns.MX", comparable)

    def test_mta_sts_downgrade_is_high(self):
        baseline = {"observations": {
            "mta_sts.policy": {"state": "present", "value": {"mode": "enforce"}}
        }}
        current = {"observations": {
            "mta_sts.policy": {"state": "present", "value": {"mode": "testing"}}
        }}
        changes, _ = compare_snapshots(baseline, current)
        self.assertEqual(changes[0]["severity"], "high")


if __name__ == "__main__":
    unittest.main()
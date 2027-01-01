import importlib.util
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "collect_rules.py"
SPEC = importlib.util.spec_from_file_location("collect_rules", SCRIPT)
collect_rules = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(collect_rules)


class RuleLogicTests(unittest.TestCase):
    def test_payload_yaml(self):
        text = "payload:\n  - '+.Example.com'\n  - 'example.net'\n"
        self.assertEqual(
            collect_rules.extract_source_rules(text, "fixture"),
            ["+.Example.com", "example.net"],
        )

    def test_plain_txt(self):
        text = "# comment\n+.example.com\nexample.net\n"
        self.assertEqual(
            collect_rules.extract_source_rules(text, "fixture"),
            ["+.example.com", "example.net"],
        )

    def test_domain_semantics_are_not_collapsed(self):
        values = {
            collect_rules.normalize_domain_rule("EXAMPLE.COM", "fixture"),
            collect_rules.normalize_domain_rule("+.example.com", "fixture"),
            collect_rules.normalize_domain_rule("*.example.com", "fixture"),
        }
        self.assertEqual(values, {"example.com", "+.example.com", "*.example.com"})

    def test_ipcidr_normalization(self):
        self.assertEqual(
            collect_rules.normalize_ipcidr_rule("192.0.2.7/24", "fixture"),
            "192.0.2.0/24",
        )
        self.assertEqual(
            collect_rules.normalize_ipcidr_rule("2001:db8::1", "fixture"),
            "2001:db8::1/128",
        )

    def test_tracker_classification(self):
        self.assertEqual(
            collect_rules.parse_tracker_line("udp://tracker.example.com:80/announce"),
            ("domain", "tracker.example.com"),
        )
        self.assertEqual(
            collect_rules.parse_tracker_line("udp://192.0.2.1:80/announce"),
            ("ipcidr", "192.0.2.1/32"),
        )

    def test_html_response_is_rejected(self):
        with self.assertRaises(collect_rules.RuleCollectionError):
            collect_rules.extract_source_rules("<!doctype html><html></html>", "fixture")

    def test_invalid_domain_is_rejected(self):
        with self.assertRaises(collect_rules.RuleCollectionError):
            collect_rules.normalize_domain_rule("not a domain", "fixture")


if __name__ == "__main__":
    unittest.main()

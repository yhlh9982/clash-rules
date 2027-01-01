import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "collect_rules.py"
SPEC = importlib.util.spec_from_file_location("collect_rules", SCRIPT)
collect_rules = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(collect_rules)


class FakeResponse:
    def __init__(self, content, content_type="text/plain", apparent_encoding=None):
        self.content = content
        self.headers = {"Content-Type": content_type}
        self.apparent_encoding = apparent_encoding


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

    def test_utf8_chinese_header_comment_is_skipped(self):
        text = (
            "# 不翻车 bufanche.com 手机隐私上传屏蔽清单 A 级，352 条\n"
            "feedbackws.fe.apple-dns.cn\n"
            "+.alibaba\n"
        )
        self.assertEqual(
            collect_rules.extract_source_rules(text, "scblockA.txt"),
            ["feedbackws.fe.apple-dns.cn", "+.alibaba"],
        )

    def test_bom_and_zero_width_prefix_before_comment_are_skipped(self):
        text = "\ufeff\u200b  # 中文说明\nexample.com\n"
        self.assertEqual(
            collect_rules.extract_source_rules(text, "fixture"),
            ["example.com"],
        )

    def test_common_comment_prefixes_are_skipped(self):
        text = (
            "# hash comment\n"
            "! exclamation comment\n"
            "; semicolon comment\n"
            "// slash comment\n"
            "example.com\n"
        )
        self.assertEqual(
            collect_rules.extract_source_rules(text, "fixture"),
            ["example.com"],
        )

    def test_comment_only_source_is_rejected(self):
        text = "# 只有说明，没有规则\n! another comment\n"
        with self.assertRaises(collect_rules.RuleCollectionError):
            collect_rules.extract_source_rules(text, "fixture")

    def test_download_decoder_prefers_utf8_over_requests_default(self):
        body = "# 中文注释\nexample.com\n".encode("utf-8")
        response = FakeResponse(body, apparent_encoding="ISO-8859-1")
        self.assertEqual(
            collect_rules.decode_response_text(response, "https://example.test/list"),
            "# 中文注释\nexample.com\n",
        )

    def test_download_decoder_uses_declared_fallback_charset(self):
        body = "# 中文注释\nexample.com\n".encode("gbk")
        response = FakeResponse(
            body,
            content_type="text/plain; charset=gbk",
            apparent_encoding="gbk",
        )
        self.assertEqual(
            collect_rules.decode_response_text(response, "https://example.test/list"),
            "# 中文注释\nexample.com\n",
        )

    def test_domain_semantics_are_not_collapsed(self):
        values = {
            collect_rules.normalize_domain_rule("EXAMPLE.COM", "fixture"),
            collect_rules.normalize_domain_rule("+.example.com", "fixture"),
            collect_rules.normalize_domain_rule("*.example.com", "fixture"),
        }
        self.assertEqual(values, {"example.com", "+.example.com", "*.example.com"})

    def test_single_label_domain_suffix_is_valid(self):
        self.assertEqual(
            collect_rules.normalize_domain_rule("+.alibaba", "fixture"),
            "+.alibaba",
        )
        self.assertEqual(
            collect_rules.normalize_domain_rule("localhost", "fixture"),
            "localhost",
        )

    def test_empty_domain_labels_are_still_rejected(self):
        for value in ("+.", "+..alibaba", "alibaba..com"):
            with self.subTest(value=value):
                with self.assertRaises(collect_rules.RuleCollectionError):
                    collect_rules.normalize_domain_rule(value, "fixture")

    def test_ipcidr_normalization(self):
        self.assertEqual(
            collect_rules.normalize_ipcidr_rule("192.0.2.7/24", "fixture"),
            "192.0.2.0/24",
        )
        self.assertEqual(
            collect_rules.normalize_ipcidr_rule("2001:db8::1", "fixture"),
            "2001:db8::1/128",
        )

    def test_custom_rule_processor_handles_domain_and_ipcidr_directories(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            zdy_domain_dir = root / "data" / "zdy" / "domain"
            zdy_ipcidr_dir = root / "data" / "zdy" / "ipcidr"
            product_dir = root / "build" / "product"
            zdy_domain_dir.mkdir(parents=True)
            zdy_ipcidr_dir.mkdir(parents=True)
            (zdy_domain_dir / "Jcdn.txt").write_text(
                "# comment\n+.Example.com\n", encoding="utf-8"
            )
            (zdy_ipcidr_dir / "PrivateIP.txt").write_text(
                "192.0.2.7/24\n2001:db8::1\n", encoding="utf-8"
            )

            collect_rules.MANIFEST.clear()
            with mock.patch.multiple(
                collect_rules,
                ROOT_DIR=root,
                ZDY_DOMAIN_DIR=zdy_domain_dir,
                ZDY_IPCIDR_DIR=zdy_ipcidr_dir,
                STAGING_PRODUCT_DIR=product_dir,
            ):
                processed = collect_rules.process_custom_rules()

            self.assertEqual(processed, 2)
            manifest_by_name = {
                item["name"]: item["behavior"] for item in collect_rules.MANIFEST
            }
            self.assertEqual(
                manifest_by_name,
                {"Jcdn": "domain", "PrivateIP": "ipcidr"},
            )
            self.assertEqual(
                (product_dir / "Jcdn.txt").read_text(encoding="utf-8").splitlines(),
                ["+.Example.com"],
            )
            self.assertEqual(
                (product_dir / "PrivateIP.txt").read_text(encoding="utf-8").splitlines(),
                ["192.0.2.0/24", "2001:db8::1/128"],
            )
            collect_rules.MANIFEST.clear()

    def test_geoip_rule_normalization_supports_ipv4_and_ipv6(self):
        self.assertEqual(
            collect_rules.normalize_ipcidr_rule("1.0.1.7/24", "GeoIP cn"),
            "1.0.1.0/24",
        )
        self.assertEqual(
            collect_rules.normalize_ipcidr_rule("2001:db8::/32", "GeoIP cn"),
            "2001:db8::/32",
        )

    def test_geoip_processor_registers_ipcidr_manifest(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            geoip_dir = root / "data" / "Geo" / "geoip"
            source_dir = root / "build" / "source"
            product_dir = root / "build" / "product"
            geoip_dir.mkdir(parents=True)
            (geoip_dir / "geoip_cn.txt").write_text("# categories\ncn\n", encoding="utf-8")

            def fake_download_file(url, output_path):
                self.assertTrue(url.endswith("/geoip/cn.list"))
                output_path.parent.mkdir(parents=True, exist_ok=True)
                output_path.write_text(
                    "1.0.1.7/24\n2001:db8::1/128\n",
                    encoding="utf-8",
                )
                return True

            collect_rules.MANIFEST.clear()
            with mock.patch.multiple(
                collect_rules,
                ROOT_DIR=root,
                GEO_IP_DIR=geoip_dir,
                SOURCE_DIR=source_dir,
                STAGING_PRODUCT_DIR=product_dir,
            ), mock.patch.object(
                collect_rules, "download_file", side_effect=fake_download_file
            ):
                processed = collect_rules.process_geoip_rules()

            self.assertEqual(processed, 1)
            self.assertEqual(
                collect_rules.MANIFEST,
                [{
                    "name": "geoip_cn",
                    "behavior": "ipcidr",
                    "format": "text",
                    "product_file": "geoip_cn.txt",
                }],
            )
            self.assertEqual(
                (product_dir / "geoip_cn.txt").read_text(encoding="utf-8").splitlines(),
                ["1.0.1.0/24", "2001:db8::1/128"],
            )
            collect_rules.MANIFEST.clear()

    def test_geosite_processor_keeps_legacy_cnlite_output_name(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            geosite_dir = root / "data" / "Geo" / "geosite"
            source_dir = root / "build" / "source"
            product_dir = root / "build" / "product"
            geosite_dir.mkdir(parents=True)
            (geosite_dir / "cnlite_geosite.txt").write_text(
                "# categories\nexample-category\n", encoding="utf-8"
            )

            def fake_download_file(url, output_path):
                self.assertTrue(url.endswith("/geosite/example-category.list"))
                output_path.parent.mkdir(parents=True, exist_ok=True)
                output_path.write_text(
                    "full:example.com\ndomain:example.net\nregexp:.*\n",
                    encoding="utf-8",
                )
                return True

            collect_rules.MANIFEST.clear()
            with mock.patch.multiple(
                collect_rules,
                ROOT_DIR=root,
                GEO_SITE_DIR=geosite_dir,
                SOURCE_DIR=source_dir,
                STAGING_PRODUCT_DIR=product_dir,
            ), mock.patch.object(
                collect_rules, "download_file", side_effect=fake_download_file
            ):
                processed = collect_rules.process_geosite_rules()

            self.assertEqual(processed, 1)
            self.assertEqual(
                collect_rules.MANIFEST,
                [{
                    "name": "cnlite",
                    "behavior": "domain",
                    "format": "text",
                    "product_file": "cnlite.txt",
                }],
            )
            self.assertEqual(
                (product_dir / "cnlite.txt").read_text(encoding="utf-8").splitlines(),
                ["+.example.net", "example.com"],
            )
            collect_rules.MANIFEST.clear()

    def test_geoip_processor_rejects_non_ip_source_entry(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            geoip_dir = root / "data" / "Geo" / "geoip"
            source_dir = root / "build" / "source"
            product_dir = root / "build" / "product"
            geoip_dir.mkdir(parents=True)
            (geoip_dir / "geoip_cn.txt").write_text("cn\n", encoding="utf-8")

            def fake_download_file(_url, output_path):
                output_path.parent.mkdir(parents=True, exist_ok=True)
                output_path.write_text("not-an-ip-or-cidr\n", encoding="utf-8")
                return True

            collect_rules.MANIFEST.clear()
            with mock.patch.multiple(
                collect_rules,
                ROOT_DIR=root,
                GEO_IP_DIR=geoip_dir,
                SOURCE_DIR=source_dir,
                STAGING_PRODUCT_DIR=product_dir,
            ), mock.patch.object(
                collect_rules, "download_file", side_effect=fake_download_file
            ):
                with self.assertRaises(collect_rules.RuleCollectionError):
                    collect_rules.process_geoip_rules()
            collect_rules.MANIFEST.clear()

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

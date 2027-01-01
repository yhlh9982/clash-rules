#!/usr/bin/env python3
"""Collect, normalize and merge Clash rule sources into human-readable product files."""

import codecs
import ipaddress
import json
import re
import shutil
import sys
from pathlib import Path
from urllib.parse import urlparse

import requests
import yaml

ROOT_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT_DIR / "data"
ZDY_DIR = DATA_DIR / "zdy"
ZDY_DOMAIN_DIR = ZDY_DIR / "domain"
ZDY_IPCIDR_DIR = ZDY_DIR / "ipcidr"
URL_DIR = DATA_DIR / "URL"
URL_DOMAIN_DIR = URL_DIR / "domain"
URL_IPCIDR_DIR = URL_DIR / "ipcidr"
TRACKER_CONFIG_FILE = URL_DIR / "tracker.txt"
GEO_DIR = DATA_DIR / "Geo"
GEO_SITE_DIR = GEO_DIR / "geosite"
GEO_IP_DIR = GEO_DIR / "geoip"

BUILD_DIR = ROOT_DIR / "build"
SOURCE_DIR = BUILD_DIR / "source"
STAGING_PRODUCT_DIR = BUILD_DIR / "product"
PRODUCT_DIR = ROOT_DIR / "product"
MANIFEST_FILE = BUILD_DIR / "ruleset_manifest.json"

TRACKER_RAW_DIR = SOURCE_DIR / "tracker"
TRACKER_DOMAIN_PRODUCT = STAGING_PRODUCT_DIR / "trackers_domain.txt"
TRACKER_IP_PRODUCT = STAGING_PRODUCT_DIR / "trackers_ip.txt"
META_RULES_GEOSITE_BASE_URL = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite"
META_RULES_GEOIP_BASE_URL = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip"
HTTP_TIMEOUT = (15, 60)
MANIFEST = []

# Strip common invisible prefixes that can prevent a comment marker from being
# recognized (UTF-8 BOM, zero-width spaces/joiners, and direction marks).
INVISIBLE_PREFIX_CHARS = "\ufeff\u200b\u200c\u200d\u200e\u200f\u2060"
COMMENT_PREFIXES = ("#", "!", ";", "//")


class RuleCollectionError(RuntimeError):
    """Raised when a source cannot be safely converted into a rule set."""


def clean_source_line(raw_line):
    """Remove surrounding whitespace and invisible leading characters."""
    return raw_line.lstrip(" \t\r\n" + INVISIBLE_PREFIX_CHARS).strip()


def is_ignored_rule_line(raw_line):
    """Return True for blank lines and common full-line comment styles."""
    line = clean_source_line(raw_line)
    return not line or line.startswith(COMMENT_PREFIXES)


def prepare_dirs():
    """Reset temporary build data while leaving the previous product untouched."""
    if BUILD_DIR.exists():
        shutil.rmtree(BUILD_DIR)
    for directory in (STAGING_PRODUCT_DIR, SOURCE_DIR, ZDY_DOMAIN_DIR, ZDY_IPCIDR_DIR,
                      URL_DOMAIN_DIR, URL_IPCIDR_DIR, GEO_SITE_DIR, GEO_IP_DIR):
        directory.mkdir(parents=True, exist_ok=True)
    MANIFEST.clear()


def read_clean_lines(path):
    """Read non-empty, non-comment lines from a UTF-8 text file."""
    if not path.exists():
        raise RuleCollectionError(f"配置文件不存在：{path.relative_to(ROOT_DIR)}")
    lines = []
    with path.open("r", encoding="utf-8-sig") as file:
        for raw_line in file:
            line = clean_source_line(raw_line)
            if not is_ignored_rule_line(line):
                lines.append(line)
    return lines


def validate_http_url(url, config_file):
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise RuleCollectionError(
            f"URL 配置无效：{config_file.relative_to(ROOT_DIR)} -> {url}"
        )
    return url


def read_url_sources(config_file):
    urls = [validate_http_url(line, config_file) for line in read_clean_lines(config_file)]
    if not urls:
        raise RuleCollectionError(f"URL 来源配置为空：{config_file.relative_to(ROOT_DIR)}")
    return urls


def looks_like_html(text):
    sample = text.lstrip().lower()[:1000]
    return sample.startswith("<!doctype html") or sample.startswith("<html") or "<html" in sample[:300]


def decode_response_text(response, url):
    """Decode downloaded text without trusting Requests' ISO-8859-1 default."""
    content = response.content
    if not content:
        raise RuleCollectionError("响应内容为空")

    # BOM is authoritative for UTF-8/UTF-16 encoded text.
    if content.startswith(codecs.BOM_UTF8):
        return content.decode("utf-8-sig")
    if content.startswith(codecs.BOM_UTF16_LE) or content.startswith(codecs.BOM_UTF16_BE):
        return content.decode("utf-16")

    # Most rule-list sources are UTF-8. Try it first even if Requests assigned
    # ISO-8859-1 as a default for a text/plain response without a charset.
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError as error:
        utf8_error = error
        tried_encodings = ["utf-8"]

    # If UTF-8 fails, honor an explicit charset in Content-Type, then use
    # Requests' detector (charset_normalizer/chardet) as a fallback.
    content_type = response.headers.get("Content-Type", "")
    charset_match = re.search(
        r"charset\s*=\s*[\"']?([^;\"'\s]+)", content_type, re.IGNORECASE
    )
    candidate_encodings = []
    if charset_match:
        candidate_encodings.append(charset_match.group(1))
    try:
        apparent_encoding = response.apparent_encoding
    except Exception:
        apparent_encoding = None
    if apparent_encoding:
        candidate_encodings.append(apparent_encoding)

    for encoding in candidate_encodings:
        normalized_encoding = encoding.strip().lower()
        if not normalized_encoding or normalized_encoding in {item.lower() for item in tried_encodings}:
            continue
        tried_encodings.append(encoding)
        try:
            return content.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue

    raise RuleCollectionError(
        f"无法识别上游文本编码：{url}；已尝试 {', '.join(tried_encodings)}"
    ) from utf8_error


def download_text(url):
    """Download and decode text safely; reject empty and HTML responses."""
    try:
        print(f"正在下载：{url}")
        response = requests.get(
            url,
            timeout=HTTP_TIMEOUT,
            headers={"User-Agent": "clash-rules-builder/0.1"},
        )
        response.raise_for_status()
        text = decode_response_text(response, url).lstrip("\ufeff")
        if not text.strip():
            raise RuleCollectionError("响应内容为空")
        if looks_like_html(text):
            raise RuleCollectionError("响应看起来是 HTML 页面，而不是规则文件")
        return text
    except Exception as error:
        print(f"下载失败：{url}\n错误信息：{error}")
        return None


def write_text(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def download_file(url, output_path):
    text = download_text(url)
    if text is None:
        return False
    write_text(output_path, text)
    print(f"已保存到：{output_path.relative_to(ROOT_DIR)}")
    return True


def save_plain_txt(path, items):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as file:
        for item in items:
            file.write(f"{item}\n")
    print(f"已生成：{path.relative_to(ROOT_DIR)}，共 {len(items)} 条")


def save_payload_txt(path, items):
    """Write a readable YAML payload while retaining the .txt product extension."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as file:
        file.write("payload:\n")
        for item in items:
            # JSON strings are valid YAML scalars and safely quote special characters.
            file.write(f"  - {json.dumps(item, ensure_ascii=False)}\n")
    print(f"已生成：{path.relative_to(ROOT_DIR)}，共 {len(items)} 条")


def add_manifest(name, behavior, fmt, product_file):
    if any(item["name"] == name for item in MANIFEST):
        raise RuleCollectionError(f"规则集名称重复：{name}")
    MANIFEST.append({"name": name, "behavior": behavior, "format": fmt,
                     "product_file": product_file.name})


def normalize_custom_rule_line(line):
    """Keep existing custom-rule behavior, including YAML-list compatibility."""
    value = line.strip()
    if not value or value == "payload:" or value.startswith("#"):
        return None
    if value.startswith("- "):
        value = value[2:].strip()
    if len(value) >= 2:
        if value.startswith('"') and value.endswith('"'):
            value = value[1:-1]
        elif value.startswith("'") and value.endswith("'"):
            value = value[1:-1]
    return value.strip() or None


def process_custom_rules():
    """Process custom domain and IP/CIDR rule files from their own folders."""
    print("\n========== 处理自定义规则（zdy） ==========")
    processed = 0

    for config_dir, behavior in (
        (ZDY_DOMAIN_DIR, "domain"),
        (ZDY_IPCIDR_DIR, "ipcidr"),
    ):
        source_files = sorted(p for p in config_dir.glob("*.txt") if p.is_file())
        if not source_files:
            print(f"data/zdy/{config_dir.name}/ 中没有配置 {behavior} 规则，跳过。")
            continue

        for source_file in source_files:
            name = source_file.stem
            print(f"\n正在处理自定义规则：{name} ({behavior})")
            normalized_rules = set()
            for line in read_clean_lines(source_file):
                value = normalize_custom_rule_line(line)
                if not value:
                    continue
                if behavior == "ipcidr":
                    value = normalize_ipcidr_rule(value, source_file.name)
                # Keep the established custom-domain content semantics intact.
                normalized_rules.add(value)

            if not normalized_rules:
                raise RuleCollectionError(
                    f"自定义规则为空：{source_file.relative_to(ROOT_DIR)}"
                )

            product_file = STAGING_PRODUCT_DIR / source_file.name
            save_plain_txt(product_file, sorted(normalized_rules))
            add_manifest(name, behavior, "text", product_file)
            processed += 1

    if processed == 0:
        raise RuleCollectionError(
            "data/zdy/domain/ 和 data/zdy/ipcidr/ 中均没有找到自定义 TXT 文件"
        )
    return processed

def parse_yaml_payload(text, source_label):
    """Return payload entries for YAML payload sources, otherwise None."""
    first = next(
        (
            clean_source_line(line)
            for line in text.splitlines()
            if not is_ignored_rule_line(line)
        ),
        "",
    )
    if first == "payload:" or re.match(r"^payload\s*:", first) or first.startswith("---"):
        try:
            document = yaml.safe_load(text.lstrip("\ufeff"))
        except yaml.YAMLError as error:
            raise RuleCollectionError(f"YAML 解析失败：{source_label}: {error}") from error
        if not isinstance(document, dict) or not isinstance(document.get("payload"), list):
            raise RuleCollectionError(f"YAML 文件必须包含 payload 列表：{source_label}")
        return document["payload"]
    return None


def extract_source_rules(text, source_label):
    """Parse either a plain line list or a payload YAML source."""
    if looks_like_html(text):
        raise RuleCollectionError(f"检测到 HTML 错误页面：{source_label}")
    payload = parse_yaml_payload(text, source_label)
    if payload is not None:
        raw_items = payload
    else:
        raw_items = []
        for raw_line in text.splitlines():
            line = clean_source_line(raw_line)
            if is_ignored_rule_line(line):
                continue
            if line.startswith("- "):
                line = clean_source_line(line[2:])
            if len(line) >= 2 and line[0] == line[-1] and line[0] in {"'", '"'}:
                try:
                    line = yaml.safe_load(line)
                except yaml.YAMLError as error:
                    raise RuleCollectionError(
                        f"規則引號解析失敗：{source_label}: {line}"
                    ) from error
            raw_items.append(line)
    rules = []
    for index, item in enumerate(raw_items, start=1):
        if not isinstance(item, str):
            raise RuleCollectionError(f"規則項必須是字串：{source_label} 第 {index} 項")
        value = clean_source_line(item)
        if value and not is_ignored_rule_line(value):
            rules.append(value)
    if not rules:
        raise RuleCollectionError(f"來源未包含任何規則：{source_label}")
    return rules


def normalize_domain_rule(value, source_label):
    """Lowercase and normalize domain spelling without collapsing match semantics."""
    rule = clean_source_line(value).lower()
    if any(c.isspace() for c in rule) or "," in rule:
        raise RuleCollectionError(f"無效的 domain 規則：{source_label}: {value}")
    prefix, hostname = "", rule
    if rule.startswith("+."):
        prefix, hostname = "+.", rule[2:]
    elif rule.startswith("*."):
        prefix, hostname = "*.", rule[2:]
    hostname = hostname.rstrip(".")
    if not hostname or ":" in hostname or "/" in hostname:
        raise RuleCollectionError(f"無效的 domain 規則：{source_label}: {value}")
    try:
        hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError as error:
        raise RuleCollectionError(f"無效的 domain 規則：{source_label}: {value}") from error
    labels = hostname.split(".")
    # Mihomo domain payloads may contain single-label hostnames, e.g. +.alibaba.
    # Do not enforce a public-DNS/FQDN requirement here; validate each label instead.
    if any(
        not label or not re.fullmatch(r"[a-z0-9_-]+", label)
        or label.startswith("-") or label.endswith("-") for label in labels
    ):
        raise RuleCollectionError(f"無效的 domain 規則：{source_label}: {value}")
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        raise RuleCollectionError(f"IP 地址不應放入 domain 规则集：{source_label}: {value}")
    return prefix + hostname


def normalize_ipcidr_rule(value, source_label):
    """Canonicalize an IP/CIDR without mixing it with domain rules."""
    token = value.strip()
    try:
        try:
            network = ipaddress.ip_network(token, strict=False)
        except ValueError:
            address = ipaddress.ip_address(token)
            prefix = 32 if address.version == 4 else 128
            network = ipaddress.ip_network(f"{address}/{prefix}", strict=False)
    except ValueError as error:
        raise RuleCollectionError(f"無效的 ipcidr 規則：{source_label}: {value}") from error
    return network.with_prefixlen


def process_url_rules():
    """Aggregate every URL source under domain/ and ipcidr/."""
    print("\n========== 处理通用 URL 规则 ==========")
    for config_dir, behavior in ((URL_DOMAIN_DIR, "domain"), (URL_IPCIDR_DIR, "ipcidr")):
        config_files = sorted(p for p in config_dir.glob("*.txt") if p.is_file())
        for config_file in config_files:
            name = config_file.stem
            urls = read_url_sources(config_file)
            aggregated = set()
            source_total = 0
            print(f"\n正在聚合 URL 规则集：{name} ({behavior})")
            for index, url in enumerate(urls, start=1):
                text = download_text(url)
                if text is None:
                    raise RuleCollectionError(
                        f"URL 规则集 {name} 下载失败；严格模式下终止本次构建"
                    )
                source_file = SOURCE_DIR / "URL" / behavior / name / f"source-{index:03d}.txt"
                write_text(source_file, text)
                source_label = f"{config_file.name} -> {url}"
                parsed = extract_source_rules(text, source_label)
                if behavior == "domain":
                    normalized = [normalize_domain_rule(v, source_label) for v in parsed]
                else:
                    normalized = [normalize_ipcidr_rule(v, source_label) for v in parsed]
                aggregated.update(normalized)
                source_total += len(parsed)
                print(f"来源 {index}：{len(parsed)} 条，累计唯一规则 {len(aggregated)} 条")

            if not aggregated:
                raise RuleCollectionError(f"URL 规则集没有有效规则：{name}")
            sorted_rules = sorted(aggregated)
            product_file = STAGING_PRODUCT_DIR / f"{name}.txt"
            save_payload_txt(product_file, sorted_rules)
            add_manifest(name, behavior, "yaml", product_file)
            print(
                f"规则集 {name} 汇总：来源 {len(urls)} 个，合并前 {source_total} 条，"
                f"去重后 {len(sorted_rules)} 条，合并重复 {source_total - len(sorted_rules)} 条"
            )

def is_ip(value):
    """判断字符串是否为 IPv4 或 IPv6。"""
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def normalize_domain(domain):
    """规范化从 Tracker URL 中取得的主机名；不自动增加 +.。"""
    value = domain.strip().lower().rstrip(".")
    if not value:
        return None
    if value.startswith("*."):
        value = value[2:]
    if value.startswith("."):
        value = value[1:]
    if not value or "." not in value or any(character.isspace() for character in value):
        return None
    return value


def ip_to_cidr(ip):
    """将单个 IP 转换为 CIDR。"""
    try:
        ip_obj = ipaddress.ip_address(ip.strip("[]"))
        if ip_obj.version == 4:
            return f"{ip_obj.compressed}/32"
        return f"{ip_obj.compressed}/128"
    except ValueError:
        return None


def parse_tracker_line(raw_line):
    """从一条 Tracker 地址中提取主机；逻辑与原版保持一致。"""
    line = raw_line.strip()
    if not line:
        return None, None
    try:
        if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", line):
            line = "udp://" + line
        parsed = urlparse(line)
        host = parsed.hostname
        if not host:
            return None, None
        host = host.strip("[]").lower()
        if is_ip(host):
            cidr = ip_to_cidr(host)
            if cidr:
                return "ipcidr", cidr
            return None, None
        domain = normalize_domain(host)
        if domain:
            return "domain", domain
        return None, None
    except Exception:
        return None, None


def parse_trackers(lines):
    """解析 Tracker 地址并统计合并情况，保留原版分类和计数口径。"""
    domains = set()
    ip_cidrs = set()
    parsed_domain_occurrences = 0
    parsed_ip_occurrences = 0
    failed_lines = []

    for raw_line in lines:
        rule_type, value = parse_tracker_line(raw_line)
        if rule_type == "domain":
            parsed_domain_occurrences += 1
            domains.add(value)
        elif rule_type == "ipcidr":
            parsed_ip_occurrences += 1
            ip_cidrs.add(value)
        else:
            failed_lines.append(raw_line)

    stats = {
        "source_lines": len(lines),
        "parsed_lines": parsed_domain_occurrences + parsed_ip_occurrences,
        "failed_lines": len(failed_lines),
        "domain_occurrences": parsed_domain_occurrences,
        "ip_occurrences": parsed_ip_occurrences,
        "unique_domains": len(domains),
        "unique_ip_cidrs": len(ip_cidrs),
        "merged_domain_duplicates": parsed_domain_occurrences - len(domains),
        "merged_ip_duplicates": parsed_ip_occurrences - len(ip_cidrs),
        "unique_rules": len(domains) + len(ip_cidrs),
    }
    return sorted(domains), sorted(ip_cidrs), failed_lines, stats


def print_tracker_stats(stats, failed_lines):
    """输出 Tracker 数量检查结果，保留原有统计项。"""
    print("\n========== Tracker 数量核对 ==========")
    print(f"源文件有效行数：{stats['source_lines']}")
    print(f"成功解析行数：{stats['parsed_lines']}")
    print(f"解析失败行数：{stats['failed_lines']}")
    print(f"域名出现次数：{stats['domain_occurrences']}")
    print(f"IP 出现次数：{stats['ip_occurrences']}")
    print(f"唯一域名规则数：{stats['unique_domains']}")
    print(f"唯一 IP/CIDR 规则数：{stats['unique_ip_cidrs']}")
    print(f"相同域名被合并数量：{stats['merged_domain_duplicates']}")
    print(f"相同 IP 被合并数量：{stats['merged_ip_duplicates']}")
    print(f"最终唯一规则总数：{stats['unique_rules']}")

    expected_parsed = stats["source_lines"] - stats["failed_lines"]
    if stats["parsed_lines"] != expected_parsed:
        print("警告：成功解析统计与预期数量不一致。")
    if stats["unique_rules"] != stats["source_lines"]:
        difference = stats["source_lines"] - stats["unique_rules"]
        print("说明：最终唯一规则数与源文件行数不同。")
        print(f"差值：{difference}")
        print(
            "原因是相同主机使用不同协议、端口或路径时，"
            "domain/ipcidr 规则只能保留一个唯一主机。"
        )
    if failed_lines:
        print("\n解析失败示例（最多显示 20 条）：")
        for line in failed_lines[:20]:
            print(f"  - {line}")


def process_trackers():
    """Read multiple Tracker URLs but keep the original dedicated parser."""
    print("\n========== 处理 Tracker 规则 ==========")
    urls = read_url_sources(TRACKER_CONFIG_FILE)
    combined_lines = []
    for index, url in enumerate(urls, start=1):
        text = download_text(url)
        if text is None:
            raise RuleCollectionError(f"Tracker 来源下载失败：{url}；严格模式下终止本次构建")
        source_file = TRACKER_RAW_DIR / f"source-{index:03d}.txt"
        write_text(source_file, text)
        print(f"Tracker 原始来源已保存到：{source_file.relative_to(ROOT_DIR)}")
        source_lines = [
            clean_source_line(line)
            for line in text.splitlines()
            if not is_ignored_rule_line(line)
        ]
        combined_lines.extend(source_lines)
        print(f"来源 {index}：{len(source_lines)} 条")

    combined_raw_file = TRACKER_RAW_DIR / "trackers_all.txt"
    write_text(combined_raw_file, "\n".join(combined_lines) + "\n")
    print(f"Tracker 合并原始文件：{combined_raw_file.relative_to(ROOT_DIR)}")

    domains, ip_cidrs, failed_lines, stats = parse_trackers(combined_lines)
    print_tracker_stats(stats, failed_lines)
    if not domains and not ip_cidrs:
        raise RuleCollectionError("Tracker 解析后没有任何有效规则")

    save_plain_txt(TRACKER_DOMAIN_PRODUCT, domains)
    save_plain_txt(TRACKER_IP_PRODUCT, ip_cidrs)
    written_total = len(domains) + len(ip_cidrs)
    if written_total != stats["unique_rules"]:
        raise RuleCollectionError("Tracker 写入规则数量与统计数量不一致")

    add_manifest("trackers_domain", "domain", "text", TRACKER_DOMAIN_PRODUCT)
    add_manifest("trackers_ip", "ipcidr", "text", TRACKER_IP_PRODUCT)
    print(f"Tracker 最终输出规则总数：{written_total}")


def normalize_geosite_line(line):
    """Convert MetaCubeX geosite list entries into domain rules."""
    value = line.strip()
    if not value:
        return None
    if value.startswith("full:"):
        domain = value[5:].strip().lower()
        if not domain or "." not in domain or any(c.isspace() for c in domain):
            return None
        return domain
    if value.startswith("domain:"):
        domain = value[7:].strip().lower().strip(".")
        if not domain or "." not in domain or any(c.isspace() for c in domain):
            return None
        return f"+.{domain}"
    # regexp: and keyword: cannot be represented by domain behavior; keep filtering them.
    if ":" in value:
        return None
    value = value.lower().strip()
    if not value or "." not in value or any(c.isspace() for c in value):
        return None
    if value.startswith("+."):
        return value
    if value.startswith("."):
        return f"+{value}"
    return f"+.{value}"


def _geo_output_name(config_file, legacy_suffix=None):
    """Return the product/MRS name for a Geo category configuration file.

    GeoSite keeps backward compatibility with the former
    ``<name>_geosite.txt`` naming convention. GeoIP names are used verbatim,
    e.g. ``geoip_cn.txt`` produces ``geoip_cn.mrs``.
    """
    output_name = config_file.stem
    if legacy_suffix and output_name.endswith(legacy_suffix):
        output_name = output_name[:-len(legacy_suffix)]
    if not output_name or output_name in {".", ".."}:
        raise RuleCollectionError(
            f"Geo 配置文件名无法生成规则集名称：{config_file.name}"
        )
    return output_name


def _validate_geo_category(category, config_file, kind):
    if not re.fullmatch(r"[A-Za-z0-9_.!-]+", category):
        raise RuleCollectionError(
            f"无效的 {kind} 类目名称：{config_file.name}: {category}"
        )


def process_geosite_rules():
    """Download GeoSite category lists and emit domain behavior rule sets."""
    print("\n========== 处理 GeoSite 规则 ==========")
    category_files = sorted(p for p in GEO_SITE_DIR.glob("*.txt") if p.is_file())
    if not category_files:
        print("未配置 GeoSite 规则集，跳过。")
        return 0

    processed = 0
    for category_file in category_files:
        # Keep old cnlite_geosite.txt input working; product stays cnlite.txt.
        output_name = _geo_output_name(category_file, "_geosite")
        categories = read_clean_lines(category_file)
        if not categories:
            raise RuleCollectionError(
                f"GeoSite 类目配置为空：{category_file.relative_to(ROOT_DIR)}"
            )

        print(f"\n正在处理 GeoSite 规则集：{output_name}")
        merged_rules = set()
        for category in categories:
            _validate_geo_category(category, category_file, "GeoSite")
            url = f"{META_RULES_GEOSITE_BASE_URL}/{category}.list"
            source_file = (
                SOURCE_DIR / "Geo" / "geosite" / output_name / f"{category}.list"
            )
            if not download_file(url, source_file):
                raise RuleCollectionError(f"GeoSite 类目下载失败：{category}")

            extracted = 0
            for line in read_clean_lines(source_file):
                normalized = normalize_geosite_line(line)
                if normalized:
                    merged_rules.add(normalized)
                    extracted += 1
            print(
                f"类目 {category}：提取 {extracted} 条，"
                f"累计唯一规则 {len(merged_rules)} 条"
            )

        if not merged_rules:
            raise RuleCollectionError(f"GeoSite 规则集为空：{output_name}")

        product_file = STAGING_PRODUCT_DIR / f"{output_name}.txt"
        save_plain_txt(product_file, sorted(merged_rules))
        add_manifest(output_name, "domain", "text", product_file)
        processed += 1

    return processed


def process_geoip_rules():
    """Download GeoIP category lists and emit IPv4/IPv6 ipcidr rule sets.

    Each file in data/Geo/geoip/ contains one MetaCubeX geoip category per
    line. For example, data/Geo/geoip/geoip_cn.txt containing ``cn`` creates
    product/geoip_cn.txt and registers behavior=ipcidr.
    """
    print("\n========== 处理 GeoIP 规则 ==========")
    category_files = sorted(p for p in GEO_IP_DIR.glob("*.txt") if p.is_file())
    if not category_files:
        print("未配置 GeoIP 规则集，跳过。")
        return 0

    processed = 0
    for category_file in category_files:
        # GeoIP config filename is the final rule-set name (no suffix rewrite).
        output_name = _geo_output_name(category_file)
        categories = read_clean_lines(category_file)
        if not categories:
            raise RuleCollectionError(
                f"GeoIP 类目配置为空：{category_file.relative_to(ROOT_DIR)}"
            )

        print(f"\n正在处理 GeoIP 规则集：{output_name}")
        merged_rules = set()
        for category in categories:
            _validate_geo_category(category, category_file, "GeoIP")
            url = f"{META_RULES_GEOIP_BASE_URL}/{category}.list"
            source_file = (
                SOURCE_DIR / "Geo" / "geoip" / output_name / f"{category}.list"
            )
            if not download_file(url, source_file):
                raise RuleCollectionError(f"GeoIP 类目下载失败：{category}")

            extracted = 0
            for line in read_clean_lines(source_file):
                normalized = normalize_ipcidr_rule(
                    line,
                    f"GeoIP {category_file.name} -> {category}",
                )
                merged_rules.add(normalized)
                extracted += 1
            print(
                f"类目 {category}：提取 {extracted} 条，"
                f"累计唯一 CIDR {len(merged_rules)} 条"
            )

        if not merged_rules:
            raise RuleCollectionError(f"GeoIP 规则集为空：{output_name}")

        product_file = STAGING_PRODUCT_DIR / f"{output_name}.txt"
        save_plain_txt(product_file, sorted(merged_rules))
        add_manifest(output_name, "ipcidr", "text", product_file)
        processed += 1

    return processed


def process_geo():
    """Process GeoSite and GeoIP independently, then share the MRS pipeline."""
    print("\n========== 处理 Geo 规则 ==========")
    geosite_count = process_geosite_rules()
    geoip_count = process_geoip_rules()
    if geosite_count + geoip_count == 0:
        raise RuleCollectionError(
            "data/Geo/geosite/ 和 data/Geo/geoip/ 中均没有找到 Geo 配置 TXT"
        )
    print(
        f"Geo 处理完成：GeoSite {geosite_count} 个规则集，"
        f"GeoIP {geoip_count} 个规则集"
    )
    return geosite_count + geoip_count

def process_cnlite():
    """Compatibility alias for the previous cnlite/GeoSite processing entry point."""
    return process_geosite_rules()


def publish_staged_product():
    """Swap product atomically after all collectors pass; preserve non-generated assets."""
    if PRODUCT_DIR.exists():
        for item in PRODUCT_DIR.iterdir():
            # All .txt files are generated outputs. Old YAML rule files are obsolete too.
            if item.is_file() and item.suffix.lower() in {".txt", ".yaml", ".yml"}:
                continue
            destination = STAGING_PRODUCT_DIR / item.name
            if item.is_dir():
                shutil.copytree(item, destination, dirs_exist_ok=True)
            else:
                shutil.copy2(item, destination)

    backup = BUILD_DIR / "product.previous"
    if backup.exists():
        shutil.rmtree(backup)
    moved_old = False
    try:
        if PRODUCT_DIR.exists():
            PRODUCT_DIR.rename(backup)
            moved_old = True
        STAGING_PRODUCT_DIR.rename(PRODUCT_DIR)
    except Exception:
        if moved_old and backup.exists() and not PRODUCT_DIR.exists():
            backup.rename(PRODUCT_DIR)
        raise
    else:
        if backup.exists():
            shutil.rmtree(backup)


def write_manifest():
    if not MANIFEST:
        raise RuleCollectionError("没有生成任何规则集")
    MANIFEST_FILE.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST_FILE.write_text(
        json.dumps(MANIFEST, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def main():
    try:
        prepare_dirs()
        process_custom_rules()
        process_url_rules()
        process_trackers()
        process_geo()
        write_manifest()
        publish_staged_product()
    except Exception as error:
        print(f"\n规则收集失败：{error}", file=sys.stderr)
        sys.exit(1)
    print("\n全部资料收集和整理完成。")
    print(f"可读产物目录：{PRODUCT_DIR}")
    print(f"规则集清单：{MANIFEST_FILE}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Convert collected product TXT files into Mihomo MRS rule sets."""

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
BUILD_DIR = ROOT_DIR / "build"
PRODUCT_DIR = ROOT_DIR / "product"
DIST_DIR = ROOT_DIR / "dist"
STAGING_DIST_DIR = BUILD_DIR / "dist"
MANIFEST_FILE = BUILD_DIR / "ruleset_manifest.json"


class BuildError(RuntimeError):
    pass


def load_manifest():
    if not MANIFEST_FILE.exists():
        raise BuildError("缺少 build/ruleset_manifest.json，请先执行 scripts/collect_rules.py")
    try:
        items = json.loads(MANIFEST_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise BuildError(f"无法读取规则集清单：{error}") from error
    if not isinstance(items, list) or not items:
        raise BuildError("规则集清单为空或格式错误")
    return items


def validate_item(item):
    if not isinstance(item, dict):
        raise BuildError("规则集清单项目必须是对象")
    name, behavior, fmt, filename = (
        item.get("name"), item.get("behavior"), item.get("format"), item.get("product_file")
    )
    if not isinstance(name, str) or not name or Path(name).name != name:
        raise BuildError(f"无效规则集名称：{name!r}")
    if behavior not in {"domain", "ipcidr"}:
        raise BuildError(f"不支持的 behavior：{name}: {behavior!r}")
    if fmt not in {"text", "yaml"}:
        raise BuildError(f"不支持的输入格式：{name}: {fmt!r}")
    if not isinstance(filename, str) or Path(filename).name != filename or not filename.endswith(".txt"):
        raise BuildError(f"无效的 product 文件名：{name}: {filename!r}")
    source_file = PRODUCT_DIR / filename
    if not source_file.is_file():
        raise BuildError(f"找不到 product 文件：{source_file.relative_to(ROOT_DIR)}")
    if not source_file.read_text(encoding="utf-8-sig").strip():
        raise BuildError(f"product 文件为空：{source_file.relative_to(ROOT_DIR)}")
    return name, behavior, fmt, source_file


def run_conversion(mihomo_bin, behavior, fmt, source_file, output_file):
    command = [mihomo_bin, "convert-ruleset", behavior, fmt, str(source_file), str(output_file)]
    print("执行：" + " ".join(command))
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.stdout.strip():
        print(result.stdout.strip())
    if result.returncode != 0:
        raise BuildError(
            f"MRS 转换失败：{source_file.name}\nstdout: {result.stdout}\nstderr: {result.stderr}"
        )
    if not output_file.is_file() or output_file.stat().st_size == 0:
        raise BuildError(f"MRS 未生成或为空：{output_file.name}")
    if result.stderr.strip():
        print(result.stderr.strip(), file=sys.stderr)


def replace_dist():
    backup = BUILD_DIR / "dist.previous"
    if backup.exists():
        shutil.rmtree(backup)
    moved_old = False
    try:
        if DIST_DIR.exists():
            DIST_DIR.rename(backup)
            moved_old = True
        STAGING_DIST_DIR.rename(DIST_DIR)
    except Exception:
        if moved_old and backup.exists() and not DIST_DIR.exists():
            backup.rename(DIST_DIR)
        raise
    else:
        if backup.exists():
            shutil.rmtree(backup)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mihomo", default=os.environ.get("MIHOMO_BIN", "mihomo"))
    args = parser.parse_args()
    try:
        items = load_manifest()
        if STAGING_DIST_DIR.exists():
            shutil.rmtree(STAGING_DIST_DIR)
        STAGING_DIST_DIR.mkdir(parents=True, exist_ok=True)
        names = set()
        for item in items:
            name, behavior, fmt, source_file = validate_item(item)
            if name in names:
                raise BuildError(f"规则集名称重复：{name}")
            names.add(name)
            run_conversion(args.mihomo, behavior, fmt, source_file, STAGING_DIST_DIR / f"{name}.mrs")
        expected = {f"{name}.mrs" for name in names}
        actual = {path.name for path in STAGING_DIST_DIR.glob("*.mrs")}
        if actual != expected:
            raise BuildError(f"dist 文件数量不匹配：expected={expected}, actual={actual}")
        replace_dist()
    except Exception as error:
        print(f"\nMRS 构建失败：{error}", file=sys.stderr)
        sys.exit(1)
    outputs = sorted(path.name for path in DIST_DIR.glob("*.mrs"))
    print(f"\nMRS 构建完成，共 {len(outputs)} 个文件：")
    for name in outputs:
        print(f"  - {name}")


if __name__ == "__main__":
    main()

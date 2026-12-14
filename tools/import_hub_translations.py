#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Import Japanese and Simplified Chinese HUB descriptions from SoftEther.

    python3 tools/import_hub_translations.py --dry-run
    python3 tools/import_hub_translations.py SoftEtherVPN_Stable-4.44-9807-rtm

Uses Python 3.9+ only. Existing nonempty translations, including drafts, win.
Run again after updating the HUB option table or running lupdate.
"""

import argparse
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONTEXT = "SoftEtherHubOption"
ENTRY = re.compile(
    r'\{\s*"([^"]+)",\s*QT_TRANSLATE_NOOP\("SoftEtherHubOption",\s*'
    r'("(?:[^"\\]|\\.)*")\s*\)\s*\}'
)


def read_options():
    header = (ROOT / "src/SoftEtherHubOptionTable.h").read_text(encoding="utf-8")
    options = {key: json.loads(text) for key, text in ENTRY.findall(header)}
    if not options or len(options) != header.count("QT_TRANSLATE_NOOP"):
        raise ValueError("Unrecognized or duplicate entry in SoftEtherHubOptionTable.h")
    return options


def read_table(directory, language):
    path = directory / f"strtable_{language}.stb"
    table = {}
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if not line.startswith("HUB_AO_"):
            continue
        key, text = line.split(None, 1)
        name = key.removeprefix("HUB_AO_")
        if name in table or not text.strip():
            raise ValueError(f"{path}: duplicate or empty {key}")
        table[name] = text.strip()
    return table


def merge(path, locale, options, table):
    if path.exists():
        parser = ET.XMLParser(target=ET.TreeBuilder(insert_comments=True))
        root = ET.parse(path, parser).getroot()
        if root.tag != "TS" or root.get("language") != locale:
            raise ValueError(f"Unexpected catalog language or format: {path}")
    else:
        root = ET.Element("TS", version="2.1", language=locale, sourcelanguage="en")

    context = root.find(f"context[name='{CONTEXT}']")
    if context is None:
        context = ET.SubElement(root, "context")
        ET.SubElement(context, "name").text = CONTEXT
    messages = {m.findtext("source"): m for m in context.findall("message")
                if m.find("comment") is None}
    added = 0
    for key, source in options.items():
        message = messages.get(source)
        if message is None:
            message = ET.SubElement(context, "message")
            ET.SubElement(message, "source").text = source
        translation = message.find("translation")
        if translation is None:
            translation = ET.SubElement(message, "translation")
        if translation.text or len(translation) or translation.get("type", "unfinished") != "unfinished":
            continue
        translation.attrib.pop("type", None)
        translation.text = table[key]
        added += 1

    print(f"{path.name}: {added} imported, {len(options) - added} preserved")
    if not added:
        return None
    # Match the indentation used by Qt Linguist for top-level contexts.
    root.text = "\n"
    for child in root:
        if child.tag == "context":
            ET.indent(child, space="    ")
        child.tail = "\n"
    return ('<?xml version="1.0" encoding="utf-8"?>\n<!DOCTYPE TS>\n'
            + ET.tostring(root, encoding="unicode") + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("source", type=Path, nargs="?", help="SoftEther source root (auto-detected by default)")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "translations")
    parser.add_argument("--dry-run", action="store_true", help="validate and report without writing")
    args = parser.parse_args()
    if args.source is None:
        roots = [p for p in ROOT.glob("SoftEtherVPN_Stable-*") if p.is_dir()]
        if len(roots) != 1:
            parser.error("Specify the SoftEther source root explicitly.")
        args.source = roots[0]

    try:
        directory = args.source / "src/bin/hamcore"
        options = read_options()
        english = read_table(directory, "en")
        if len(set(options.values())) != len(options):
            raise ValueError("Duplicate English descriptions need Qt disambiguation.")
        for key, text in options.items():
            if english.get(key) != text:
                raise ValueError(f"Missing or changed English text for HUB_AO_{key}")

        # Validate both catalogs before writing either one.
        updates = {}
        for language, locale in (("ja", "ja"), ("cn", "zh_CN")):
            table = read_table(directory, language)
            missing = options.keys() - table.keys()
            if missing:
                raise ValueError(f"{locale}: missing keys: {', '.join(sorted(missing))}")
            path = args.output_dir / f"qvpnsmgr_{locale}.ts"
            updates[path] = merge(path, locale, options, table)

        if not args.dry_run:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            for path, content in updates.items():
                if content is not None:
                    path.write_text(content, encoding="utf-8")
    except (ValueError, OSError, ET.ParseError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()

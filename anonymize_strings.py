#!/usr/bin/env python3
"""Replace UTF-8 and MSVC wchar_t strings from a JSON rule list.

Usage:
    anonymize_strings.py binary.exe -json jsonfile.json -out binary_anonymous.exe

Rules are applied in their listed order using ASCII case-insensitive matching.
Every UTF-8 and UTF-16LE occurrence is replaced without changing its byte
length. Short replacements are null-padded and long replacements are truncated.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn


@dataclass(frozen=True)
class Replacement:
    utf8_find: bytes
    utf8_replacement: bytes
    utf16le_find: bytes
    utf16le_replacement: bytes
    find_text: str


def fail(message: str) -> NoReturn:
    raise ValueError(message)


def fit_replacement(replacement: bytes, width: int) -> bytes:
    return replacement[:width].ljust(width, b"\0")


def load_replacements(path: Path) -> list[Replacement]:
    try:
        with path.open(encoding="utf-8") as rules_file:
            document = json.load(rules_file)
    except json.JSONDecodeError as error:
        fail(f"invalid JSON in {path}: {error}")

    if not isinstance(document, list):
        fail("the JSON document must be a list of replacement records")

    replacements: list[Replacement] = []
    for index, record in enumerate(document, start=1):
        if not isinstance(record, dict):
            fail(f"record {index} must be an object")

        unexpected = set(record) - {"find", "replacement"}
        if unexpected:
            names = ", ".join(sorted(unexpected))
            fail(f"record {index} has unexpected field(s): {names}")

        find_text = record.get("find")
        replacement_text = record.get("replacement")
        if not isinstance(find_text, str) or not isinstance(replacement_text, str):
            fail(f'record {index} must contain string fields "find" and "replacement"')
        if not find_text:
            fail(f'record {index} has an empty "find" value')
        utf8_find = find_text.encode("utf-8")
        utf16le_find = find_text.encode("utf-16le")
        utf8_replacement = replacement_text.encode("utf-8")
        utf16le_replacement = replacement_text.encode("utf-16le")

        replacements.append(
            Replacement(
                utf8_find=utf8_find,
                utf8_replacement=fit_replacement(
                    utf8_replacement, len(utf8_find)
                ),
                utf16le_find=utf16le_find,
                utf16le_replacement=fit_replacement(
                    utf16le_replacement, len(utf16le_find)
                ),
                find_text=find_text,
            )
        )

    return replacements


def write_atomically(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output_file:
            temporary_name = output_file.name
            output_file.write(data)
        os.replace(temporary_name, path)
    except BaseException:
        if temporary_name is not None:
            try:
                os.unlink(temporary_name)
            except FileNotFoundError:
                pass
        raise


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Replace UTF-8 and MSVC UTF-16LE wchar_t strings in a binary file "
            "using case-insensitive JSON rules."
        )
    )
    parser.add_argument("binary", type=Path, help="binary file to read")
    parser.add_argument(
        "-json", "--json", dest="json_path", required=True, type=Path,
        help="JSON file containing find/replacement records",
    )
    parser.add_argument(
        "-out", "--out", dest="output", required=True, type=Path,
        help="path for the modified binary file",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    try:
        replacements = load_replacements(args.json_path)
        data = args.binary.read_bytes()

        total = 0
        for rule in replacements:
            utf8_pattern = re.compile(re.escape(rule.utf8_find), re.IGNORECASE)
            data, utf8_count = utf8_pattern.subn(
                lambda _match: rule.utf8_replacement, data
            )
            utf16le_pattern = re.compile(
                re.escape(rule.utf16le_find), re.IGNORECASE
            )
            data, utf16le_count = utf16le_pattern.subn(
                lambda _match: rule.utf16le_replacement, data
            )
            count = utf8_count + utf16le_count
            total += count
            print(
                f"{rule.find_text!r}: replaced {count} occurrence(s) "
                f"({utf8_count} UTF-8, {utf16le_count} UTF-16LE)"
            )

        write_atomically(args.output, data)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    print(f"wrote {args.output} ({total} total replacement(s))")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

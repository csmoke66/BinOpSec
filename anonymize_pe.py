#!/usr/bin/env python3
"""Selectively remove identifying metadata from a Windows PE file.

The output keeps the same size as the input. Every removal is opt-in, including
entry-point and loader-directory removal, so metadata-only scrubs can retain the
original loader fields. Flags can scrub resources, certificates, timestamps,
toolchain metadata, .NET metadata, raw tail bytes, appended data, or replace
section names. Both PE32 and PE32+ files are supported, including .exe, .dll,
and .sys images.

Usage:
    anonymize_pe.py input.exe -out anonymized.exe [options]

Entry-point, import, subsystem, and image-characteristic removal makes an image
unsuitable for normal loading or execution. Even loadable output can still be
identified through its code, constants, size, and structure.
"""

from __future__ import annotations

import argparse
from bisect import bisect_right
import hashlib
import os
import secrets
import stat
import struct
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn


PE32_MAGIC = 0x10B
PE32_PLUS_MAGIC = 0x20B
SECTION_HEADER_SIZE = 40
DEBUG_DIRECTORY_ENTRY_SIZE = 28
RESOURCE_DIRECTORY_HEADER_SIZE = 16
RESOURCE_DIRECTORY_ENTRY_SIZE = 8
RESOURCE_DATA_ENTRY_SIZE = 16
COR20_HEADER_SIZE = 72
COFF_SYMBOL_SIZE = 18
SECTION_NAME_LENGTH = 8
SECTION_NAME_ALPHABET = (
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
)
RICH_DANS_SIGNATURE = 0x536E6144
COR20_DATA_DIRECTORY_OFFSETS = (8, 24, 32, 40, 48, 56, 64)

IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002
IMAGE_FILE_DEBUG_STRIPPED = 0x0200
IMAGE_FILE_SYSTEM = 0x1000
IMAGE_FILE_DLL = 0x2000
PE_TYPE_FLAGS = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_SYSTEM | IMAGE_FILE_DLL

EXPORT_DIRECTORY = 0
IMPORT_DIRECTORY = 1
RESOURCE_DIRECTORY = 2
SECURITY_DIRECTORY = 4
DEBUG_DIRECTORY = 6
LOAD_CONFIG_DIRECTORY = 10
BOUND_IMPORT_DIRECTORY = 11
IAT_DIRECTORY = 12
DELAY_IMPORT_DIRECTORY = 13
COM_DESCRIPTOR_DIRECTORY = 14
LOADER_DIRECTORY_NAMES = {
    EXPORT_DIRECTORY: "export",
    IMPORT_DIRECTORY: "import",
    DEBUG_DIRECTORY: "debug",
    BOUND_IMPORT_DIRECTORY: "bound-import",
    IAT_DIRECTORY: "IAT",
    DELAY_IMPORT_DIRECTORY: "delay-import",
}


class PeFormatError(ValueError):
    """Raised when an input is not a structurally valid PE image."""


@dataclass(frozen=True)
class Section:
    name_offset: int
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_offset: int


@dataclass(frozen=True)
class DataDirectory:
    entry_offset: int
    rva: int
    size: int


@dataclass(frozen=True)
class AnonymizationResult:
    image_type: str
    zeroed_bytes: int
    randomized_sections: int
    certificate_bytes_removed: int = 0
    resource_bytes_removed: int = 0
    dotnet_bytes_removed: int = 0
    timestamps_removed: int = 0
    rich_header_bytes_removed: int = 0
    dos_stub_bytes_removed: int = 0
    header_slack_bytes_removed: int = 0
    section_padding_bytes_removed: int = 0
    overlay_bytes_removed: int = 0


def fail(message: str) -> NoReturn:
    raise PeFormatError(message)


class PeImage:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pe_offset = 0
        self.coff_offset = 0
        self.optional_offset = 0
        self.optional_size = 0
        self.entry_point_offset = 0
        self.checksum_offset = 0
        self.subsystem_offset = 0
        self.characteristics_offset = 0
        self.characteristics = 0
        self.number_of_directories = 0
        self.directory_offset = 0
        self.size_of_headers = 0
        self.section_table_end = 0
        self.sections: list[Section] = []
        self.image_type = "unknown"
        self._parse()

    def _require_range(self, offset: int, size: int, description: str) -> None:
        if offset < 0 or size < 0 or offset + size > len(self.data):
            fail(f"{description} extends outside the file")

    def _u16(self, offset: int, description: str) -> int:
        self._require_range(offset, 2, description)
        return struct.unpack_from("<H", self.data, offset)[0]

    def _u32(self, offset: int, description: str) -> int:
        self._require_range(offset, 4, description)
        return struct.unpack_from("<I", self.data, offset)[0]

    def _parse(self) -> None:
        self._require_range(0, 64, "DOS header")
        if self.data[:2] != b"MZ":
            fail("missing DOS MZ signature")

        self.pe_offset = self._u32(0x3C, "DOS e_lfanew field")
        self._require_range(
            self.pe_offset, 24, "PE signature and COFF header"
        )
        if self.data[self.pe_offset : self.pe_offset + 4] != b"PE\0\0":
            fail("missing PE signature")

        self.coff_offset = self.pe_offset + 4
        number_of_sections = self._u16(
            self.coff_offset + 2, "COFF number of sections"
        )
        self.optional_size = self._u16(
            self.coff_offset + 16, "COFF optional-header size"
        )
        self.characteristics_offset = self.coff_offset + 18
        self.characteristics = self._u16(
            self.characteristics_offset, "COFF characteristics"
        )
        self.optional_offset = self.coff_offset + 20
        self._require_range(
            self.optional_offset, self.optional_size, "PE optional header"
        )

        magic = self._u16(self.optional_offset, "optional-header magic")
        if magic == PE32_MAGIC:
            number_of_directories_offset = 92
            directory_offset = 96
        elif magic == PE32_PLUS_MAGIC:
            number_of_directories_offset = 108
            directory_offset = 112
        else:
            fail(f"unsupported optional-header magic 0x{magic:04x}")

        if self.optional_size < directory_offset:
            fail("optional header is too small for its PE format")

        self.entry_point_offset = self.optional_offset + 16
        self.checksum_offset = self.optional_offset + 64
        self.subsystem_offset = self.optional_offset + 68
        self._require_range(self.entry_point_offset, 4, "entry-point field")
        self._require_range(self.checksum_offset, 4, "checksum field")
        self._require_range(self.subsystem_offset, 2, "subsystem field")

        self.size_of_headers = self._u32(
            self.optional_offset + 60, "size-of-headers field"
        )
        if self.size_of_headers > len(self.data):
            fail("declared PE headers extend outside the file")

        self.number_of_directories = self._u32(
            self.optional_offset + number_of_directories_offset,
            "number of data directories",
        )
        available_directories = (self.optional_size - directory_offset) // 8
        self.number_of_directories = min(
            self.number_of_directories, available_directories
        )
        self.directory_offset = self.optional_offset + directory_offset

        section_table = self.optional_offset + self.optional_size
        self.section_table_end = (
            section_table + number_of_sections * SECTION_HEADER_SIZE
        )
        self._require_range(
            section_table,
            number_of_sections * SECTION_HEADER_SIZE,
            "PE section table",
        )
        for index in range(number_of_sections):
            offset = section_table + index * SECTION_HEADER_SIZE
            self.sections.append(
                Section(
                    name_offset=offset,
                    virtual_size=self._u32(
                        offset + 8, f"section {index + 1} virtual size"
                    ),
                    virtual_address=self._u32(
                        offset + 12, f"section {index + 1} virtual address"
                    ),
                    raw_size=self._u32(
                        offset + 16, f"section {index + 1} raw size"
                    ),
                    raw_offset=self._u32(
                        offset + 20, f"section {index + 1} raw offset"
                    ),
                )
            )

        subsystem = self._u16(self.subsystem_offset, "subsystem field")
        if self.characteristics & IMAGE_FILE_DLL:
            self.image_type = "DLL"
        elif self.characteristics & IMAGE_FILE_SYSTEM or subsystem == 1:
            self.image_type = "SYS"
        else:
            self.image_type = "EXE"

    def directory(self, index: int) -> DataDirectory | None:
        if index >= self.number_of_directories:
            return None
        entry_offset = self.directory_offset + index * 8
        return DataDirectory(
            entry_offset=entry_offset,
            rva=self._u32(entry_offset, f"data-directory {index} RVA"),
            size=self._u32(entry_offset + 4, f"data-directory {index} size"),
        )

    def rva_file_ranges(
        self,
        rva: int,
        size: int,
        description: str,
        reject_ambiguous: bool = False,
    ) -> list[tuple[int, int]]:
        if size == 0:
            return []
        end = rva + size
        if end > 0x1_0000_0000:
            fail(f"{description} has an overflowing RVA range")

        ranges: list[tuple[int, int]] = []
        cursor = rva
        while cursor < end:
            if cursor < self.size_of_headers:
                chunk_end = min(end, self.size_of_headers)
                file_offset = cursor
            else:
                containing_sections = [
                    section
                    for section in self.sections
                    if section.virtual_address
                    <= cursor
                    < section.virtual_address + section.raw_size
                ]
                if not containing_sections:
                    fail(f"{description} RVA 0x{cursor:x} is not file-backed")
                if reject_ambiguous and len(containing_sections) > 1:
                    fail(
                        f"{description} RVA 0x{cursor:x} has ambiguous "
                        "section mappings"
                    )
                containing = containing_sections[0]
                chunk_end = min(
                    end, containing.virtual_address + containing.raw_size
                )
                if reject_ambiguous and any(
                    section is not containing
                    and section.raw_size
                    and section.virtual_address < chunk_end
                    and cursor
                    < section.virtual_address + section.raw_size
                    for section in self.sections
                ):
                    fail(
                        f"{description} RVA range has ambiguous section "
                        "mappings"
                    )
                file_offset = containing.raw_offset + (
                    cursor - containing.virtual_address
                )

            chunk_size = chunk_end - cursor
            self._require_range(file_offset, chunk_size, description)
            ranges.append((file_offset, file_offset + chunk_size))
            cursor = chunk_end

        return ranges

    def contiguous_rva_offset(
        self, rva: int, size: int, description: str
    ) -> int:
        ranges = self.rva_file_ranges(rva, size, description)
        if len(ranges) != 1:
            fail(f"{description} is not contiguous in the file")
        return ranges[0][0]


def checked_file_range(
    data: bytes, offset: int, size: int, description: str
) -> tuple[int, int]:
    if offset < 0 or size < 0 or offset + size > len(data):
        fail(f"{description} extends outside the file")
    return offset, offset + size


def collect_debug_payloads(
    image: PeImage, directory: DataDirectory
) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    entry_count = directory.size // DEBUG_DIRECTORY_ENTRY_SIZE
    for index in range(entry_count):
        entry_rva = directory.rva + index * DEBUG_DIRECTORY_ENTRY_SIZE
        entry_offset = image.contiguous_rva_offset(
            entry_rva,
            DEBUG_DIRECTORY_ENTRY_SIZE,
            f"debug-directory entry {index + 1}",
        )
        data_size = image._u32(
            entry_offset + 16, f"debug entry {index + 1} data size"
        )
        data_rva = image._u32(
            entry_offset + 20, f"debug entry {index + 1} data RVA"
        )
        data_offset = image._u32(
            entry_offset + 24, f"debug entry {index + 1} data offset"
        )
        if data_size == 0:
            continue
        if data_offset:
            ranges.append(
                checked_file_range(
                    image.data,
                    data_offset,
                    data_size,
                    f"debug entry {index + 1} payload",
                )
            )
        elif data_rva:
            ranges.extend(
                image.rva_file_ranges(
                    data_rva,
                    data_size,
                    f"debug entry {index + 1} payload",
                )
            )
    return ranges


def collect_coff_symbol_data(image: PeImage) -> list[tuple[int, int]]:
    ranges = [(image.coff_offset + 8, image.coff_offset + 16)]
    symbol_offset = image._u32(image.coff_offset + 8, "COFF symbol-table offset")
    symbol_count = image._u32(image.coff_offset + 12, "COFF symbol count")
    if symbol_offset == 0 or symbol_count == 0:
        return ranges

    symbols_size = symbol_count * COFF_SYMBOL_SIZE
    symbols_end = symbol_offset + symbols_size
    ranges.append(
        checked_file_range(
            image.data, symbol_offset, symbols_size, "COFF symbol table"
        )
    )

    if symbols_end + 4 <= len(image.data):
        string_table_size = image._u32(symbols_end, "COFF string-table size")
        if string_table_size >= 4:
            ranges.append(
                checked_file_range(
                    image.data,
                    symbols_end,
                    string_table_size,
                    "COFF string table",
                )
            )
    return ranges


def directory_has_data(
    directory: DataDirectory, description: str
) -> bool:
    if bool(directory.rva) != bool(directory.size):
        fail(f"{description} has an inconsistent address and size")
    return bool(directory.rva)


def read_rva(image: PeImage, rva: int, size: int, description: str) -> bytes:
    return b"".join(
        image.data[start:end]
        for start, end in image.rva_file_ranges(
            rva, size, description, reject_ambiguous=True
        )
    )


def resource_relative_rva(
    directory: DataDirectory,
    relative_offset: int,
    size: int,
    description: str,
) -> int:
    if (
        relative_offset > directory.size
        or size > directory.size - relative_offset
    ):
        fail(f"{description} extends outside the resource directory")
    rva = directory.rva + relative_offset
    if rva + size > 0x1_0000_0000:
        fail(f"{description} has an overflowing RVA range")
    return rva


def collect_resource_data(
    image: PeImage,
    directory: DataDirectory,
    collect_payloads: bool,
) -> tuple[list[tuple[int, int]], list[tuple[int, int]], int]:
    if not directory_has_data(directory, "resource directory"):
        return [], [], 0

    resource_ranges = image.rva_file_ranges(
        directory.rva,
        directory.size,
        "resource directory",
        reject_ambiguous=True,
    )
    timestamp_ranges: list[tuple[int, int]] = []
    timestamp_count = 0
    payload_ranges: list[tuple[int, int]] = []
    visited: set[int] = set()
    active: set[int] = set()
    stack: list[tuple[int, bool]] = [(0, False)]

    while stack:
        relative_offset, exiting = stack.pop()
        if exiting:
            active.remove(relative_offset)
            visited.add(relative_offset)
            continue
        if relative_offset in visited:
            continue
        if relative_offset in active:
            fail("resource directory contains a cycle")

        header_rva = resource_relative_rva(
            directory,
            relative_offset,
            RESOURCE_DIRECTORY_HEADER_SIZE,
            "resource-directory header",
        )
        header = read_rva(
            image,
            header_rva,
            RESOURCE_DIRECTORY_HEADER_SIZE,
            "resource-directory header",
        )
        named_count, identifier_count = struct.unpack_from("<HH", header, 12)
        entry_count = named_count + identifier_count
        entries_relative = relative_offset + RESOURCE_DIRECTORY_HEADER_SIZE
        resource_relative_rva(
            directory,
            entries_relative,
            entry_count * RESOURCE_DIRECTORY_ENTRY_SIZE,
            "resource-directory entries",
        )
        timestamp_ranges.extend(
            image.rva_file_ranges(
                header_rva + 4,
                4,
                "resource-directory timestamp",
                reject_ambiguous=True,
            )
        )
        timestamp_count += 1

        active.add(relative_offset)
        stack.append((relative_offset, True))
        children: list[int] = []
        for entry_index in range(entry_count):
            entry_relative = (
                entries_relative
                + entry_index * RESOURCE_DIRECTORY_ENTRY_SIZE
            )
            entry_rva = resource_relative_rva(
                directory,
                entry_relative,
                RESOURCE_DIRECTORY_ENTRY_SIZE,
                "resource-directory entry",
            )
            entry = read_rva(
                image,
                entry_rva,
                RESOURCE_DIRECTORY_ENTRY_SIZE,
                "resource-directory entry",
            )
            name_or_identifier, child = struct.unpack("<II", entry)
            if name_or_identifier & 0x8000_0000:
                name_relative = name_or_identifier & 0x7FFF_FFFF
                name_rva = resource_relative_rva(
                    directory,
                    name_relative,
                    2,
                    "resource name length",
                )
                name_length = struct.unpack(
                    "<H", read_rva(image, name_rva, 2, "resource name length")
                )[0]
                resource_relative_rva(
                    directory,
                    name_relative + 2,
                    name_length * 2,
                    "resource name",
                )

            child_relative = child & 0x7FFF_FFFF
            if child & 0x8000_0000:
                children.append(child_relative)
                continue

            data_entry_rva = resource_relative_rva(
                directory,
                child_relative,
                RESOURCE_DATA_ENTRY_SIZE,
                "resource data entry",
            )
            data_entry = read_rva(
                image,
                data_entry_rva,
                RESOURCE_DATA_ENTRY_SIZE,
                "resource data entry",
            )
            if collect_payloads:
                data_rva, data_size = struct.unpack_from("<II", data_entry)
                if data_size and not data_rva:
                    fail("resource payload has a size but no RVA")
                if data_size:
                    payload_ranges.extend(
                        image.rva_file_ranges(
                            data_rva,
                            data_size,
                            "resource payload",
                            reject_ambiguous=True,
                        )
                    )

        for child_relative in reversed(children):
            stack.append((child_relative, False))

    resource_ranges.extend(payload_ranges)
    return resource_ranges, timestamp_ranges, timestamp_count


def collect_load_config_timestamp(
    image: PeImage, directory: DataDirectory
) -> list[tuple[int, int]]:
    if not directory_has_data(directory, "load-config directory"):
        return []
    if directory.size < 8:
        fail("load-config directory is too small for its timestamp")
    header = read_rva(
        image, directory.rva, 8, "load-config directory header"
    )
    if struct.unpack_from("<I", header)[0] < 8:
        fail("load-config structure is too small for its timestamp")
    return image.rva_file_ranges(
        directory.rva + 4,
        4,
        "load-config timestamp",
        reject_ambiguous=True,
    )


def collect_dotnet_data(
    image: PeImage, directory: DataDirectory
) -> list[tuple[int, int]]:
    if not directory_has_data(directory, ".NET CLI header"):
        return []
    if directory.size < COR20_HEADER_SIZE:
        fail(".NET CLI header is too small")

    header = read_rva(
        image, directory.rva, COR20_HEADER_SIZE, ".NET CLI header"
    )
    header_size = struct.unpack_from("<I", header)[0]
    if header_size < COR20_HEADER_SIZE:
        fail(".NET CLI header has an invalid size")
    if header_size > directory.size:
        fail(".NET CLI header size exceeds its data-directory size")

    ranges = image.rva_file_ranges(
        directory.rva,
        directory.size,
        ".NET CLI header",
        reject_ambiguous=True,
    )
    for field_offset in COR20_DATA_DIRECTORY_OFFSETS:
        data_rva, data_size = struct.unpack_from("<II", header, field_offset)
        if data_size and not data_rva:
            fail(".NET CLI data has a size but no RVA")
        if data_size:
            ranges.extend(
                image.rva_file_ranges(
                    data_rva,
                    data_size,
                    ".NET CLI data",
                    reject_ambiguous=True,
                )
            )
    return ranges


def find_rich_header_range(image: PeImage) -> tuple[int, int] | None:
    dans_offsets: dict[tuple[int, int], list[int]] = {}
    for offset in range(64, max(64, image.pe_offset - 15), 4):
        key = image._u32(offset + 4, "Rich-header candidate key")
        if (
            image._u32(offset, "Rich-header candidate marker") ^ key
            != RICH_DANS_SIGNATURE
            or image._u32(offset + 8, "Rich-header candidate padding")
            != key
            or image._u32(offset + 12, "Rich-header candidate padding")
            != key
        ):
            continue
        dans_offsets.setdefault((key, offset % 8), []).append(offset)

    candidates: set[tuple[int, int]] = set()
    for rich_offset in range(64, max(64, image.pe_offset - 7), 4):
        if image.data[rich_offset : rich_offset + 4] != b"Rich":
            continue
        key = image._u32(rich_offset + 4, "Rich-header XOR key")
        matching_offsets = dans_offsets.get((key, rich_offset % 8), [])
        # A Rich header has at least one complete 8-byte product/count record.
        match_count = bisect_right(matching_offsets, rich_offset - 24)
        if match_count > 1:
            fail("multiple valid Rich headers were found")
        if match_count == 1:
            candidates.add((matching_offsets[0], rich_offset + 8))
            if len(candidates) > 1:
                fail("multiple valid Rich headers were found")
    return next(iter(candidates), None)


def collect_section_padding(image: PeImage) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    content_ranges: list[tuple[int, int]] = []
    for index, section in enumerate(image.sections, start=1):
        if not section.raw_size:
            continue
        checked_file_range(
            image.data,
            section.raw_offset,
            section.raw_size,
            f"section {index} raw data",
        )
        content_size = (
            section.virtual_size if section.virtual_size else section.raw_size
        )
        content_size = min(content_size, section.raw_size)
        content_ranges.append(
            (section.raw_offset, section.raw_offset + content_size)
        )
        if content_size < section.raw_size:
            ranges.append(
                (
                    section.raw_offset + content_size,
                    section.raw_offset + section.raw_size,
                )
            )

    for padding_start, padding_end in ranges:
        if any(
            padding_start < content_end and content_start < padding_end
            for content_start, content_end in content_ranges
        ):
            fail("section padding overlaps another section's content")
    return ranges


def collect_header_slack(image: PeImage) -> list[tuple[int, int]]:
    if image.size_of_headers < image.section_table_end:
        fail("size of headers ends before the section table")
    slack_range = (image.section_table_end, image.size_of_headers)
    if slack_range[0] == slack_range[1]:
        return []
    for index, section in enumerate(image.sections, start=1):
        if not section.raw_size:
            continue
        raw_range = checked_file_range(
            image.data,
            section.raw_offset,
            section.raw_size,
            f"section {index} raw data",
        )
        if slack_range[0] < raw_range[1] and raw_range[0] < slack_range[1]:
            fail("header slack overlaps section raw data")
    return [slack_range]


def collect_overlay(image: PeImage) -> list[tuple[int, int]]:
    declared_end = max(image.size_of_headers, image.section_table_end)
    for index, section in enumerate(image.sections, start=1):
        if not section.raw_size:
            continue
        _, raw_end = checked_file_range(
            image.data,
            section.raw_offset,
            section.raw_size,
            f"section {index} raw data",
        )
        declared_end = max(declared_end, raw_end)
    if declared_end >= len(image.data):
        return []
    return [(declared_end, len(image.data))]


def ranges_size(ranges: list[tuple[int, int]]) -> int:
    return sum(end - start for start, end in merge_ranges(ranges))


def ranges_overlap(
    left: tuple[int, int], right: tuple[int, int]
) -> bool:
    return left[0] < right[1] and right[0] < left[1]


def merge_ranges(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[list[int]] = []
    for start, end in sorted(ranges):
        if start == end:
            continue
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [(start, end) for start, end in merged]


def checksum_section_name(
    pe_checksum: bytes, section_index: int, attempt: int
) -> bytes:
    digest = hashlib.sha256(
        b"anonymize_pe.section-name.v1\0"
        + pe_checksum
        + struct.pack("<II", section_index, attempt)
    ).digest()
    value = int.from_bytes(digest, "big") % (
        len(SECTION_NAME_ALPHABET) ** SECTION_NAME_LENGTH
    )
    characters: list[str] = []
    for _ in range(SECTION_NAME_LENGTH):
        value, character_index = divmod(value, len(SECTION_NAME_ALPHABET))
        characters.append(SECTION_NAME_ALPHABET[character_index])
    return "".join(reversed(characters)).encode("ascii")


def anonymize(
    data: bytes,
    randomize_names: bool = False,
    randomize_names_by_checksum: bool = False,
    remove_certificates: bool = False,
    remove_resources: bool = False,
    remove_timestamps: bool = False,
    remove_rich_header: bool = False,
    remove_dos_stub: bool = False,
    remove_header_slack: bool = False,
    remove_section_padding: bool = False,
    remove_overlay: bool = False,
    remove_dotnet_metadata: bool = False,
    remove_entry_point: bool = False,
    remove_checksum: bool = False,
    remove_subsystem: bool = False,
    remove_image_characteristics: bool = False,
    remove_exports: bool = False,
    remove_imports: bool = False,
    remove_debug: bool = False,
    remove_bound_imports: bool = False,
    remove_iat: bool = False,
    remove_delay_imports: bool = False,
    remove_coff_symbols: bool = False,
    remove_loader_metadata: bool = False,
) -> tuple[bytes, AnonymizationResult]:
    if randomize_names and randomize_names_by_checksum:
        fail("section names cannot use both randomization modes")

    randomize_sections = randomize_names or randomize_names_by_checksum
    image = PeImage(data)

    if remove_loader_metadata:
        remove_entry_point = True
        remove_checksum = True
        remove_subsystem = True
        remove_image_characteristics = True
        remove_exports = True
        remove_imports = True
        remove_debug = True
        remove_bound_imports = True
        remove_iat = True
        remove_delay_imports = True
        remove_coff_symbols = True

    ranges: list[tuple[int, int]] = []
    optional_ranges: list[tuple[int, int]] = []
    loader_field_ranges: list[tuple[int, int]] = []
    if remove_entry_point:
        loader_field_ranges.append(
            (image.entry_point_offset, image.entry_point_offset + 4)
        )
    if remove_checksum:
        loader_field_ranges.append(
            (image.checksum_offset, image.checksum_offset + 4)
        )
    if remove_subsystem:
        loader_field_ranges.append(
            (image.subsystem_offset, image.subsystem_offset + 2)
        )
    ranges.extend(loader_field_ranges)
    optional_ranges.extend(loader_field_ranges)

    if remove_coff_symbols:
        coff_symbol_ranges = collect_coff_symbol_data(image)
        ranges.extend(coff_symbol_ranges)
        optional_ranges.extend(coff_symbol_ranges)

    directory_removals = (
        (EXPORT_DIRECTORY, remove_exports),
        (IMPORT_DIRECTORY, remove_imports),
        (DEBUG_DIRECTORY, remove_debug),
        (BOUND_IMPORT_DIRECTORY, remove_bound_imports),
        (IAT_DIRECTORY, remove_iat),
        (DELAY_IMPORT_DIRECTORY, remove_delay_imports),
    )
    for index, remove_directory in directory_removals:
        if not remove_directory:
            continue
        directory = image.directory(index)
        if directory is None:
            continue
        directory_ranges = [
            (directory.entry_offset, directory.entry_offset + 8)
        ]
        if directory.rva and directory.size:
            if index == DEBUG_DIRECTORY:
                directory_ranges.extend(
                    collect_debug_payloads(image, directory)
                )
            directory_ranges.extend(
                image.rva_file_ranges(
                    directory.rva,
                    directory.size,
                    f"{LOADER_DIRECTORY_NAMES[index]} directory",
                )
            )
        ranges.extend(directory_ranges)
        optional_ranges.extend(directory_ranges)

    resource_ranges: list[tuple[int, int]] = []
    resource_timestamp_ranges: list[tuple[int, int]] = []
    resource_timestamp_count = 0
    resource_directory = image.directory(RESOURCE_DIRECTORY)
    if (remove_resources or remove_timestamps) and resource_directory is not None:
        (
            resource_ranges,
            resource_timestamp_ranges,
            resource_timestamp_count,
        ) = collect_resource_data(
            image, resource_directory, collect_payloads=remove_resources
        )
    if remove_resources and resource_directory is not None:
        ranges.append(
            (
                resource_directory.entry_offset,
                resource_directory.entry_offset + 8,
            )
        )
        ranges.extend(resource_ranges)
        optional_ranges.extend(resource_ranges)

    timestamp_ranges: list[tuple[int, int]] = []
    timestamps_removed = 0
    if remove_timestamps:
        timestamp_ranges.append((image.coff_offset + 4, image.coff_offset + 8))
        timestamps_removed += 1
        timestamp_ranges.extend(resource_timestamp_ranges)
        timestamps_removed += resource_timestamp_count
        load_config = image.directory(LOAD_CONFIG_DIRECTORY)
        if load_config is not None:
            load_config_timestamp = collect_load_config_timestamp(
                image, load_config
            )
            timestamp_ranges.extend(load_config_timestamp)
            if load_config_timestamp:
                timestamps_removed += 1
        ranges.extend(timestamp_ranges)
        optional_ranges.extend(timestamp_ranges)

    dotnet_ranges: list[tuple[int, int]] = []
    if remove_dotnet_metadata:
        dotnet_directory = image.directory(COM_DESCRIPTOR_DIRECTORY)
        if dotnet_directory is not None:
            dotnet_ranges = collect_dotnet_data(image, dotnet_directory)
            ranges.append(
                (
                    dotnet_directory.entry_offset,
                    dotnet_directory.entry_offset + 8,
                )
            )
            ranges.extend(dotnet_ranges)
            optional_ranges.extend(dotnet_ranges)

    rich_header_range: tuple[int, int] | None = None
    if remove_rich_header:
        rich_header_range = find_rich_header_range(image)
        if rich_header_range is not None:
            ranges.append(rich_header_range)
            optional_ranges.append(rich_header_range)

    dos_stub_ranges: list[tuple[int, int]] = []
    if remove_dos_stub:
        if image.pe_offset < 64:
            fail("PE header overlaps the fixed DOS header")
        if image.pe_offset > 64:
            dos_stub_ranges.append((64, image.pe_offset))
            ranges.extend(dos_stub_ranges)
            optional_ranges.extend(dos_stub_ranges)

    header_slack_ranges: list[tuple[int, int]] = []
    if remove_header_slack:
        header_slack_ranges = collect_header_slack(image)
        ranges.extend(header_slack_ranges)
        optional_ranges.extend(header_slack_ranges)

    section_padding_ranges: list[tuple[int, int]] = []
    if remove_section_padding:
        section_padding_ranges = collect_section_padding(image)
        ranges.extend(section_padding_ranges)
        optional_ranges.extend(section_padding_ranges)

    overlay_ranges: list[tuple[int, int]] = []
    if remove_overlay:
        overlay_ranges = collect_overlay(image)
        ranges.extend(overlay_ranges)
        optional_ranges.extend(overlay_ranges)

    certificate_bytes_removed = 0
    if remove_certificates or remove_overlay:
        certificate_directory = image.directory(SECURITY_DIRECTORY)
        if certificate_directory is not None:
            ranges.append(
                (
                    certificate_directory.entry_offset,
                    certificate_directory.entry_offset + 8,
                )
            )
            if directory_has_data(
                certificate_directory, "PE certificate table"
            ):
                # Unlike other data directories, this field is a file offset.
                certificate_range = checked_file_range(
                    image.data,
                    certificate_directory.rva,
                    certificate_directory.size,
                    "PE certificate table",
                )
                ranges.append(certificate_range)
                optional_ranges.append(certificate_range)
                certificate_bytes_removed = certificate_directory.size

    rewritten_ranges: list[tuple[int, int]] = []
    if remove_image_characteristics:
        rewritten_ranges.append(
            (image.characteristics_offset, image.characteristics_offset + 2)
        )
    if randomize_sections:
        rewritten_ranges.extend(
            (
                section.name_offset,
                section.name_offset + SECTION_NAME_LENGTH,
            )
            for section in image.sections
        )
    if any(
        ranges_overlap(scrub_range, rewritten_range)
        for scrub_range in optional_ranges
        for rewritten_range in rewritten_ranges
    ):
        fail("requested scrub data overlaps metadata modified by anonymization")

    output = bytearray(data)
    merged = merge_ranges(ranges)
    for start, end in merged:
        output[start:end] = b"\0" * (end - start)

    if remove_image_characteristics:
        characteristics = image.characteristics & ~(
            PE_TYPE_FLAGS | IMAGE_FILE_DEBUG_STRIPPED
        )
        struct.pack_into(
            "<H", output, image.characteristics_offset, characteristics
        )

    if randomize_sections:
        used_names = {
            bytes(
                output[
                    section.name_offset : section.name_offset
                    + SECTION_NAME_LENGTH
                ]
            )
            for section in image.sections
        }
        pe_checksum = (
            hashlib.sha256(data).digest()
            if randomize_names_by_checksum
            else None
        )
        for section_index, section in enumerate(image.sections):
            attempt = 0
            while True:
                if pe_checksum is None:
                    name = "".join(
                        secrets.choice(SECTION_NAME_ALPHABET)
                        for _ in range(SECTION_NAME_LENGTH)
                    ).encode("ascii")
                else:
                    name = checksum_section_name(
                        pe_checksum, section_index, attempt
                    )
                    attempt += 1
                if name not in used_names:
                    used_names.add(name)
                    break
            output[
                section.name_offset : section.name_offset + SECTION_NAME_LENGTH
            ] = name

    return bytes(output), AnonymizationResult(
        image_type=image.image_type,
        zeroed_bytes=sum(end - start for start, end in merged),
        randomized_sections=len(image.sections) if randomize_sections else 0,
        certificate_bytes_removed=certificate_bytes_removed,
        resource_bytes_removed=(
            ranges_size(resource_ranges) if remove_resources else 0
        ),
        dotnet_bytes_removed=ranges_size(dotnet_ranges),
        timestamps_removed=timestamps_removed,
        rich_header_bytes_removed=(
            rich_header_range[1] - rich_header_range[0]
            if rich_header_range is not None
            else 0
        ),
        dos_stub_bytes_removed=ranges_size(dos_stub_ranges),
        header_slack_bytes_removed=ranges_size(header_slack_ranges),
        section_padding_bytes_removed=ranges_size(section_padding_ranges),
        overlay_bytes_removed=ranges_size(overlay_ranges),
    )


def write_atomically(path: Path, data: bytes, source_mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
            temporary_name = output.name
            output.write(data)
        os.chmod(temporary_name, stat.S_IMODE(source_mode))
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
            "Selectively zero identifying metadata in a PE32 or PE32+ "
            "image. Every removal is opt-in."
        )
    )
    parser.add_argument("input", type=Path, help="input .exe, .dll, or .sys file")
    parser.add_argument(
        "-out",
        "--out",
        dest="output",
        required=True,
        type=Path,
        help="path for the anonymized PE file",
    )
    section_names = parser.add_mutually_exclusive_group()
    section_names.add_argument(
        "-randomize_section_names",
        "--randomize-section-names",
        action="store_true",
        help="replace every section name with a unique random 8-character name",
    )
    section_names.add_argument(
        "-randomize_section_names_by_checksum",
        "--randomize-section-names-by-checksum",
        "-deterministic_section_names",
        "--deterministic-section-names",
        dest="randomize_section_names_by_checksum",
        action="store_true",
        help=(
            "replace every section name with a unique 8-character name derived "
            "from the SHA-256 checksum of the input"
        ),
    )

    scrubbing = parser.add_argument_group("optional metadata scrubbing")
    scrubbing.add_argument(
        "-remove_certificates",
        "--remove-certificates",
        action="store_true",
        help="clear and zero the embedded PE certificate table",
    )
    scrubbing.add_argument(
        "-remove_resources",
        "--remove-resources",
        action="store_true",
        help=(
            "clear icons, version information, manifests, strings, and all "
            "other PE resources"
        ),
    )
    scrubbing.add_argument(
        "-remove_timestamps",
        "--remove-timestamps",
        action="store_true",
        help=(
            "zero COFF, resource-directory, and load-config timestamp fields"
        ),
    )
    scrubbing.add_argument(
        "-remove_rich_header",
        "--remove-rich-header",
        action="store_true",
        help="zero a validated Microsoft Rich header when present",
    )
    scrubbing.add_argument(
        "-remove_dos_stub",
        "--remove-dos-stub",
        action="store_true",
        help="zero the entire DOS stub between the fixed header and PE header",
    )
    scrubbing.add_argument(
        "-remove_dotnet_metadata",
        "--remove-dotnet-metadata",
        action="store_true",
        help=(
            "clear the .NET CLI header and its referenced metadata, resources, "
            "signature, and auxiliary data"
        ),
    )
    scrubbing.add_argument(
        "-remove_header_slack",
        "--remove-header-slack",
        action="store_true",
        help=(
            "aggressively zero header bytes after the section table; this may "
            "erase referenced header data"
        ),
    )
    scrubbing.add_argument(
        "-remove_section_padding",
        "--remove-section-padding",
        action="store_true",
        help=(
            "aggressively zero raw section tails beyond VirtualSize; this may "
            "erase data used by packers or unusual images"
        ),
    )
    scrubbing.add_argument(
        "-remove_overlay",
        "--remove-overlay",
        action="store_true",
        help=(
            "zero data appended after headers and sections; also removes the "
            "certificate table and may erase packer or installer payloads"
        ),
    )

    loader = parser.add_argument_group(
        "destructive loader and COFF metadata removal"
    )
    loader.add_argument(
        "-remove_loader_metadata",
        "--remove-loader-metadata",
        action="store_true",
        help=(
            "enable every option in this group and reproduce the script's "
            "former destructive baseline behavior"
        ),
    )
    loader.add_argument(
        "-remove_entry_point",
        "--remove-entry-point",
        action="store_true",
        help="zero AddressOfEntryPoint; the output will not start normally",
    )
    loader.add_argument(
        "-remove_checksum",
        "--remove-checksum",
        action="store_true",
        help="zero the optional-header PE checksum",
    )
    loader.add_argument(
        "-remove_subsystem",
        "--remove-subsystem",
        action="store_true",
        help="zero the PE subsystem field; this can prevent normal loading",
    )
    loader.add_argument(
        "-remove_image_characteristics",
        "--remove-image-characteristics",
        "-remove_pe_type",
        "--remove-pe-type",
        dest="remove_image_characteristics",
        action="store_true",
        help=(
            "clear EXE, DLL, SYS, and DEBUG_STRIPPED characteristic bits; "
            "this can prevent normal loading"
        ),
    )
    loader.add_argument(
        "-remove_exports",
        "--remove-exports",
        action="store_true",
        help="clear and zero the export directory",
    )
    loader.add_argument(
        "-remove_imports",
        "--remove-imports",
        action="store_true",
        help="clear and zero the normal import directory",
    )
    loader.add_argument(
        "-remove_debug",
        "--remove-debug",
        "-remove_debug_data",
        "--remove-debug-data",
        dest="remove_debug",
        action="store_true",
        help="clear and zero the debug directory and referenced payloads",
    )
    loader.add_argument(
        "-remove_bound_imports",
        "--remove-bound-imports",
        action="store_true",
        help="clear and zero the bound-import directory",
    )
    loader.add_argument(
        "-remove_iat",
        "--remove-iat",
        action="store_true",
        help="clear and zero the import address table directory",
    )
    loader.add_argument(
        "-remove_delay_imports",
        "--remove-delay-imports",
        action="store_true",
        help="clear and zero the delay-import directory",
    )
    loader.add_argument(
        "-remove_coff_symbols",
        "--remove-coff-symbols",
        action="store_true",
        help="clear and zero legacy COFF symbol and string tables",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        source = args.input.read_bytes()
        source_mode = args.input.stat().st_mode
        output, result = anonymize(
            source,
            randomize_names=args.randomize_section_names,
            randomize_names_by_checksum=(
                args.randomize_section_names_by_checksum
            ),
            remove_certificates=args.remove_certificates,
            remove_resources=args.remove_resources,
            remove_timestamps=args.remove_timestamps,
            remove_rich_header=args.remove_rich_header,
            remove_dos_stub=args.remove_dos_stub,
            remove_dotnet_metadata=args.remove_dotnet_metadata,
            remove_header_slack=args.remove_header_slack,
            remove_section_padding=args.remove_section_padding,
            remove_overlay=args.remove_overlay,
            remove_entry_point=args.remove_entry_point,
            remove_checksum=args.remove_checksum,
            remove_subsystem=args.remove_subsystem,
            remove_image_characteristics=(
                args.remove_image_characteristics
            ),
            remove_exports=args.remove_exports,
            remove_imports=args.remove_imports,
            remove_debug=args.remove_debug,
            remove_bound_imports=args.remove_bound_imports,
            remove_iat=args.remove_iat,
            remove_delay_imports=args.remove_delay_imports,
            remove_coff_symbols=args.remove_coff_symbols,
            remove_loader_metadata=args.remove_loader_metadata,
        )
        write_atomically(args.output, output, source_mode)
    except (OSError, PeFormatError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    details = (
        f"{result.image_type}, zeroed {result.zeroed_bytes} file byte(s)"
    )
    if args.remove_image_characteristics or args.remove_loader_metadata:
        details += ", cleared PE image-characteristic bits"
    if result.randomized_sections:
        details += f", randomized {result.randomized_sections} section name(s)"
    if args.remove_certificates or args.remove_overlay:
        details += (
            f", removed {result.certificate_bytes_removed} "
            "PE certificate byte(s)"
        )
    if args.remove_resources:
        details += f", removed {result.resource_bytes_removed} resource byte(s)"
    if args.remove_timestamps:
        details += f", cleared {result.timestamps_removed} timestamp field(s)"
    if args.remove_rich_header:
        details += (
            f", removed {result.rich_header_bytes_removed} Rich-header byte(s)"
        )
    if args.remove_dos_stub:
        details += f", removed {result.dos_stub_bytes_removed} DOS-stub byte(s)"
    if args.remove_dotnet_metadata:
        details += f", removed {result.dotnet_bytes_removed} .NET byte(s)"
    if args.remove_header_slack:
        details += (
            f", removed {result.header_slack_bytes_removed} "
            "header-slack byte(s)"
        )
    if args.remove_section_padding:
        details += (
            f", removed {result.section_padding_bytes_removed} "
            "section-padding byte(s)"
        )
    if args.remove_overlay:
        details += f", removed {result.overlay_bytes_removed} overlay byte(s)"
    print(f"wrote {args.output} ({details})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

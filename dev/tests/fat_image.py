"""Build small FAT16 disk images with known contents, for the disk-image tests.

Only what the tests need: 8.3 names, one level of folders, contiguous files,
deleted files (directory entry marked 0xE5, clusters freed, data left in place),
and an optional MBR partition table. The Sleuth Kit reads these like any FAT16
volume, so every file's digest can be checked against the bytes put in.
"""
from __future__ import annotations

import math
import struct
from typing import Dict, List, Optional, Sequence, Tuple

SECTOR = 512


def _name83(name: str) -> bytes:
    base, _, ext = name.upper().partition(".")
    if not base or len(base) > 8 or len(ext) > 3:
        raise ValueError("8.3 names only: %s" % name)
    return base.ljust(8).encode("ascii") + ext.ljust(3).encode("ascii")


def _entry(name: bytes, attr: int, cluster: int, size: int, deleted: bool = False) -> bytes:
    date = ((2026 - 1980) << 9) | (12 << 5) | 7
    raw = bytearray(32)
    raw[0:11] = name
    if deleted:
        raw[0] = 0xE5
    raw[11] = attr
    struct.pack_into("<HHHHHHHI", raw, 14, 0, date, date, 0, 0, date, cluster, size)
    return bytes(raw)


def build_fat16(files: Sequence[Tuple[str, bytes, bool]], size_bytes: int = 8 * 1024 * 1024,
                sectors_per_cluster: int = 1, hidden_sectors: int = 0,
                stale_folders: Sequence[str] = ()) -> bytes:
    """``files``: (path such as "DOCS/REPORT.PDF", content, deleted). Returns the volume bytes.

    ``stale_folders``: folders that also get a deleted root entry pointing to the
    same cluster, placed before the real entry (like a folder that was moved).
    """
    total = size_bytes // SECTOR
    reserved, fats, root_entries = 1, 2, 512
    root_sectors = root_entries * 32 // SECTOR
    clusters = (total - reserved - root_sectors) // sectors_per_cluster
    spf = math.ceil((clusters + 2) * 2 / SECTOR)
    clusters = (total - reserved - fats * spf - root_sectors) // sectors_per_cluster
    if not 4085 <= clusters < 65525:
        raise ValueError("not a FAT16 cluster count (%d); change size or cluster size" % clusters)
    cluster_bytes = sectors_per_cluster * SECTOR
    root_start = reserved + fats * spf
    data_start = root_start + root_sectors
    volume = bytearray(total * SECTOR)
    fat = [0] * (clusters + 2)
    fat[0], fat[1] = 0xFFF8, 0xFFFF
    next_cluster = [2]

    def allocate(length: int, mark: bool) -> int:
        count = max(1, math.ceil(length / cluster_bytes))
        first = next_cluster[0]
        if first + count > clusters + 2:
            raise ValueError("volume too small")
        for index in range(first, first + count):
            fat[index] = (index + 1 if index < first + count - 1 else 0xFFFF) if mark else 0
        next_cluster[0] += count
        return first

    def write_cluster_data(first: int, data: bytes) -> None:
        offset = (data_start + (first - 2) * sectors_per_cluster) * SECTOR
        volume[offset:offset + len(data)] = data

    folders: Dict[str, List[Tuple[str, bytes, bool]]] = {}
    root_items: List[Tuple[str, bytes, bool]] = []
    for path, data, deleted in files:
        parts = path.split("/")
        if len(parts) == 1:
            root_items.append((parts[0], data, deleted))
        elif len(parts) == 2:
            folders.setdefault(parts[0], []).append((parts[1], data, deleted))
        else:
            raise ValueError("one folder level only: %s" % path)

    root = bytearray()
    for folder, items in folders.items():
        first = allocate(cluster_bytes, True)
        entries = bytearray(_entry(b".          ", 0x10, first, 0) + _entry(b"..         ", 0x10, 0, 0))
        for name, data, deleted in items:
            cluster = allocate(len(data), not deleted) if data else 0
            if data:
                write_cluster_data(cluster, data)
            entries += _entry(_name83(name), 0x20, cluster, len(data), deleted)
        if len(entries) > cluster_bytes:
            raise ValueError("too many files in one folder for one cluster")
        write_cluster_data(first, bytes(entries))
        if folder in stale_folders:
            root += _entry(_name83(folder), 0x10, first, 0, deleted=True)
        root += _entry(_name83(folder), 0x10, first, 0)
    for name, data, deleted in root_items:
        cluster = allocate(len(data), not deleted) if data else 0
        if data:
            write_cluster_data(cluster, data)
        root += _entry(_name83(name), 0x20, cluster, len(data), deleted)
    volume[root_start * SECTOR:root_start * SECTOR + len(root)] = root

    boot = bytearray(SECTOR)
    boot[0:3] = b"\xEB\x3C\x90"
    boot[3:11] = b"MSWIN4.1"
    struct.pack_into("<HBHBHHBHHHII", boot, 11, SECTOR, sectors_per_cluster, reserved, fats,
                     root_entries, total if total < 65536 else 0, 0xF8, spf, 63, 255,
                     hidden_sectors, total if total >= 65536 else 0)
    boot[36], boot[38] = 0x80, 0x29
    struct.pack_into("<I", boot, 39, 0x20261207)
    boot[43:54] = b"THESIS TEST"
    boot[54:62] = b"FAT16   "
    boot[510:512] = b"\x55\xAA"
    volume[0:SECTOR] = boot
    table = b"".join(struct.pack("<H", value) for value in fat)
    for copy in range(fats):
        offset = (reserved + copy * spf) * SECTOR
        volume[offset:offset + len(table)] = table
    return bytes(volume)


def build_mbr_image(volume: bytes, start_sector: int = 2048) -> bytes:
    """Wrap a FAT16 volume (built with hidden_sectors=start_sector) in an MBR disk."""
    mbr = bytearray(SECTOR)
    entry = struct.pack("<B3sB3sII", 0x80, b"\x00\x02\x00", 0x0E, b"\xFE\xFF\xFF",
                        start_sector, len(volume) // SECTOR)
    mbr[446:462] = entry
    struct.pack_into("<I", mbr, 440, 0x12345678)
    mbr[510:512] = b"\x55\xAA"
    return bytes(mbr) + bytes((start_sector - 1) * SECTOR) + volume


def sample_files(seed: int = 7, large: Optional[int] = None) -> List[Tuple[str, bytes, bool]]:
    """A mixed evidence set: documents, images, audio, a video, a deleted file."""
    import random
    rng = random.Random(seed)
    files = [
        ("DOCS/REPORT.PDF", rng.randbytes(150_000), False),
        ("DOCS/NOTES.TXT", b"case notes\r\n" * 300, False),
        ("DOCS/BUDGET.XLS", rng.randbytes(40_000), False),
        ("PHOTOS/IMG001.JPG", rng.randbytes(300_000), False),
        ("PHOTOS/IMG002.PNG", rng.randbytes(90_000), False),
        ("PHOTOS/OLD.JPG", rng.randbytes(60_000), True),   # deleted
        ("AUDIO.MP3", rng.randbytes(500_000), False),
        ("EMPTY.LOG", b"", False),
        ("SETUP.EXE", rng.randbytes(700_000), False),
    ]
    if large:
        files.append(("VIDEO.MP4", rng.randbytes(large), False))
    return files

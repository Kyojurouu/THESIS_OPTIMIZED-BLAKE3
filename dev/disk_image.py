#!/usr/bin/env python3
"""Read the files inside forensic disk images (raw, split raw, E01).

The Autopsy module receives every file of a data source from The Sleuth Kit.
This module gives the standalone application the same view, using The Sleuth
Kit's Python binding (``pytsk3``) and libewf (``pyewf``) for E01 images:

* images: raw (.dd .img .raw .bin .iso), split raw (.001, .002, ...) and E01
  (all segments: .E01, .E02, ...);
* volumes: the partition table is read (volumes named ``vol<address>``, as in
  Autopsy); an image without a partition table is read as one file system;
* files: regular files, deleted files whose metadata still exists, orphan files,
  file-system metadata files ($MFT, $FAT1, ...) and NTFS alternate data streams
  (``name:stream``) — the objects Autopsy lists as files;
* skipped (counted, not hashed): directories and unallocated space, as in the
  Autopsy module; file slack and carved files are not produced.

A file inside an image is identified by ``<image path>::<inner path>``, e.g.
``C:\\cases\\usb.dd::/vol2/Documents/report.pdf``. Each entry opens a stream
with ``readinto()``, so it can be sent to the hashing engine exactly like a
local file. Reading is sequential and single-threaded (pytsk3 objects are not
thread-safe). The BLAKE3 digest of a file inside an image is the digest of its
content bytes, the same value Autopsy's module produces for that file.
"""

from __future__ import annotations

import os
import time
import re
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

try:  # optional dependencies: the rest of the toolkit works without them
    import pytsk3  # The Sleuth Kit (Apache-2.0)
except Exception:  # pragma: no cover - depends on the installation
    pytsk3 = None
try:
    import pyewf  # libewf (LGPL-3.0)
except Exception:  # pragma: no cover
    pyewf = None

SEPARATOR = "::"
RAW_EXTENSIONS = (".dd", ".img", ".raw", ".bin", ".iso", ".001")
EWF_EXTENSIONS = (".e01", ".ex01")
IMAGE_EXTENSIONS = RAW_EXTENSIONS + EWF_EXTENSIONS
INSTALL_HINT = "pip install pytsk3 libewf-python"


class DiskImageError(Exception):
    """The image cannot be opened or contains no readable file system."""


def available() -> Tuple[bool, str]:
    """Whether disk images can be opened, and what is missing if not."""
    if pytsk3 is None:
        return False, "The Sleuth Kit Python binding (pytsk3) is not installed: %s" % INSTALL_HINT
    if pyewf is None:
        return True, "raw images only; E01 needs libewf-python (%s)" % INSTALL_HINT
    return True, "raw, split raw and E01 images"


def is_disk_image(path: os.PathLike[str] | str) -> bool:
    """True for the extensions treated as disk images (case-insensitive)."""
    name = str(path).lower()
    return name.endswith(IMAGE_EXTENSIONS) or bool(re.search(r"\.e0[1-9]$", name))


def is_later_segment(path: os.PathLike[str] | str) -> bool:
    """True for image.002, image.003, ... or image.E02, ... when the first segment exists."""
    name = str(path)
    raw = re.search(r"\.(\d{3})$", name)
    if raw and int(raw.group(1)) > 1:
        return os.path.isfile("%s.%0*d" % (name[:raw.start()], len(raw.group(1)), 1))
    ewf = re.search(r"\.([eE])(\d{2})$", name)
    if ewf and int(ewf.group(2)) > 1:
        return os.path.isfile("%s.%s01" % (name[:ewf.start()], ewf.group(1)))
    return False


def is_virtual_path(path: str) -> bool:
    return SEPARATOR in str(path)


def split_virtual_path(path: str) -> Tuple[str, str]:
    image, inner = str(path).split(SEPARATOR, 1)
    return image, inner


# ─────────────────────────────────────────────────────────────────────────────
# Image access (raw, split raw, E01)
# ─────────────────────────────────────────────────────────────────────────────

def _split_segments(path: str) -> List[str]:
    """``image.001`` -> [image.001, image.002, ...] (consecutive, existing)."""
    match = re.search(r"\.(\d{3})$", path)
    if not match:
        return [path]
    stem, width = path[:match.start()], len(match.group(1))
    segments, number = [], int(match.group(1))
    while os.path.isfile("%s.%0*d" % (stem, width, number)):
        segments.append("%s.%0*d" % (stem, width, number))
        number += 1
    return segments or [path]


if pytsk3 is not None:
    class _SegmentedImage(pytsk3.Img_Info):
        """Concatenated raw segments (image.001, image.002, ...)."""

        def __init__(self, segments: Sequence[str]) -> None:
            self._handles = [open(s, "rb") for s in segments]
            self._sizes = [os.path.getsize(s) for s in segments]
            super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

        def close(self) -> None:
            for handle in self._handles:
                handle.close()

        def read(self, offset: int, size: int) -> bytes:
            out = bytearray()
            for handle, length in zip(self._handles, self._sizes):
                if size <= 0:
                    break
                if offset >= length:
                    offset -= length
                    continue
                handle.seek(offset)
                chunk = handle.read(min(size, length - offset))
                out += chunk
                size -= len(chunk)
                offset = 0
            return bytes(out)

        def get_size(self) -> int:
            return sum(self._sizes)

    class _EwfImage(pytsk3.Img_Info):
        """E01 image through libewf."""

        def __init__(self, handle: Any) -> None:
            self._handle = handle
            super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

        def close(self) -> None:
            self._handle.close()

        def read(self, offset: int, size: int) -> bytes:
            self._handle.seek(offset)
            return self._handle.read(size)

        def get_size(self) -> int:
            return self._handle.get_media_size()


def _open_img(path: str) -> Tuple[Any, List[str]]:
    if pytsk3 is None:
        raise DiskImageError(available()[1])
    lower = path.lower()
    if lower.endswith(EWF_EXTENSIONS) or re.search(r"\.e0[1-9]$", lower):
        if pyewf is None:
            raise DiskImageError("E01 images need libewf-python: %s" % INSTALL_HINT)
        segments = pyewf.glob(path)
        handle = pyewf.handle()
        handle.open(segments)
        return _EwfImage(handle), list(segments)
    segments = _split_segments(path)
    if len(segments) > 1:
        return _SegmentedImage(segments), segments
    return pytsk3.Img_Info(path), segments


def _fs_type_name(value: Any) -> str:
    """'FAT16', 'NTFS', 'EXT4', ... from The Sleuth Kit's file-system type value."""
    number = int(value)
    for attribute in dir(pytsk3):
        if (attribute.startswith("TSK_FS_TYPE_") and not attribute.endswith(("_DETECT", "_MASK"))
                and isinstance(getattr(pytsk3, attribute), int) and int(getattr(pytsk3, attribute)) == number):
            return attribute[len("TSK_FS_TYPE_"):]
    return str(number)


# ─────────────────────────────────────────────────────────────────────────────
# Entries
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class ImageEntry:
    """One file (or alternate data stream) inside a disk image."""

    image: "DiskImage" = field(repr=False)
    volume: str
    inner_path: str
    name: str
    size: int
    meta_addr: int
    attr_type: Optional[int]
    attr_id: Optional[int]
    allocated: bool
    kind: str            # "file", "deleted file", "metadata file", "alternate data stream"
    fs_index: int = field(repr=False, default=0)

    @property
    def path(self) -> str:
        return "%s%s%s" % (self.image.path, SEPARATOR, self.inner_path)

    @property
    def folder(self) -> str:
        return "%s%s%s" % (os.path.basename(self.image.path), SEPARATOR,
                           self.inner_path.rsplit("/", 1)[0] or "/")

    def open(self) -> "EntryStream":
        return EntryStream(self)

    def __fspath__(self) -> str:  # lets os.path.basename(entry) give the file name
        return self.path


class EntryStream:
    """Binary stream over one entry's content (``readinto`` / ``read``)."""

    SPARSE_FLAG = 0x40      # TSK_FS_ATTR_SPARSE

    def __init__(self, entry: ImageEntry) -> None:
        self.entry = entry
        fs = entry.image.file_systems[entry.fs_index][2]
        self._file = fs.open_meta(inode=entry.meta_addr)
        self._offset = 0
        # Where the stored data ends. Past the initialized size of an NTFS attribute, and in a
        # sparse attribute (for example $BadClus:$Bad), there is no data on disk: its content
        # is zeros, which The Sleuth Kit gives Autopsy as zero bytes. pytsk3 can return nothing
        # there, so those bytes are filled with zeros, as Autopsy reads them.
        self._zeros_from: Optional[int] = None
        self._sparse = False
        try:
            for attribute in self._file:
                info = attribute.info
                if entry.attr_type is not None and (int(info.type) != int(entry.attr_type)
                                                    or int(info.id) != int(entry.attr_id)):
                    continue
                if entry.attr_type is None and int(info.type) not in (128, 1, 0x1100):   # default data stream
                    continue
                self._sparse = bool(int(info.flags) & self.SPARSE_FLAG)
                nrd = getattr(info, "nrd", None)
                initialized = getattr(nrd, "initsize", None) if nrd is not None else None
                if initialized is not None and 0 <= int(initialized) < entry.size:
                    self._zeros_from = int(initialized)
                break
        except Exception:
            pass

    def _no_stored_data(self, position: int) -> bool:
        return self._sparse or (self._zeros_from is not None and position >= self._zeros_from)

    def read(self, size: int = -1) -> bytes:
        remaining = self.entry.size - self._offset
        if size is None or size < 0 or size > remaining:
            size = remaining
        if size <= 0:
            return b""
        try:
            if self.entry.attr_type is not None:
                data = self._file.read_random(self._offset, size, self.entry.attr_type, self.entry.attr_id)
            else:
                data = self._file.read_random(self._offset, size)
        except (IOError, OSError):
            if not self._no_stored_data(self._offset):
                raise
            data = b""
        if len(data) < size and self._no_stored_data(self._offset + len(data)):
            data = bytes(data) + bytes(size - len(data))   # unwritten region: zeros
        self._offset += len(data)
        return data

    def readinto(self, buffer: Any) -> int:
        view = memoryview(buffer)
        data = self.read(len(view))
        view[:len(data)] = data
        return len(data)

    def close(self) -> None:
        self._file = None

    def __enter__(self) -> "EntryStream":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()


class DiskImage:
    """An opened disk image and its file systems."""

    def __init__(self, path: os.PathLike[str] | str) -> None:
        self.path = str(Path(path).resolve())
        if not os.path.isfile(self.path):
            raise DiskImageError("image not found: %s" % self.path)
        try:
            self._img, self.segments = _open_img(self.path)
            self.size = int(self._img.get_size())
        except DiskImageError:
            raise
        except Exception as exc:  # truncated or damaged image, unreadable E01 segment, ...
            detail = str(exc).split(". ")[0].strip() or type(exc).__name__  # libewf chains many lines
            raise DiskImageError("could not open %s as a disk image (damaged or incomplete?): %s"
                                 % (os.path.basename(self.path), detail)) from exc
        # (volume name, byte offset, FS_Info, file-system type name)
        self.file_systems: List[Tuple[str, int, Any, str]] = []
        self.notes: List[str] = []
        self.partition_table = False
        self._find_file_systems()
        if not self.file_systems:
            self.close()
            raise DiskImageError("no file system that The Sleuth Kit can read was found in %s"
                                 % os.path.basename(self.path))

    def _add_fs(self, name: str, offset: int) -> bool:
        try:
            fs = pytsk3.FS_Info(self._img, offset=offset)
        except Exception:
            return False
        self.file_systems.append((name, offset, fs, _fs_type_name(fs.info.ftype)))
        return True

    def _find_file_systems(self) -> None:
        try:
            volumes = pytsk3.Volume_Info(self._img)
        except Exception:
            volumes = None
        if volumes is None:
            if not self._add_fs("", 0):
                self.notes.append("no partition table and no file system at offset 0")
            return
        self.partition_table = True
        block = int(volumes.info.block_size)
        for part in volumes:
            description = part.desc.decode("utf-8", "replace") if isinstance(part.desc, bytes) else str(part.desc)
            if not part.flags & pytsk3.TSK_VS_PART_FLAG_ALLOC:
                continue  # unallocated space or the partition table itself
            name = "vol%d" % part.addr
            if not self._add_fs(name, int(part.start) * block):
                self.notes.append("%s (%s): no readable file system" % (name, description))

    # file listing
    def entries(self, *, alternate_streams: bool = True,
                skipped: Optional[Dict[str, int]] = None) -> Iterator[ImageEntry]:
        """Every file of every file system, sorted by path.

        Each folder is read once. When several directory entries point to the
        same folder (for example a stale deleted entry left after the folder was
        moved), its files are listed once, under the best path: an allocated
        entry is preferred to a deleted one, then the shorter path. The extra
        entries are counted in ``skipped`` (optional dict), with everything else
        that was not listed.
        """
        counts = skipped if skipped is not None else {}

        def count(reason: str) -> None:
            counts[reason] = counts.get(reason, 0) + 1

        def text(raw: Any) -> str:
            return raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)

        for index, (volume, _offset, fs, _type) in enumerate(self.file_systems):
            root = int(fs.info.root_inum)
            # Step 1: read every folder once; remember every entry that points to a folder.
            refs: Dict[int, List[Tuple[int, str, bool]]] = {}   # folder -> (parent, name, allocated)
            files: List[Tuple[int, str, ImageEntry, Any]] = []  # (parent folder, name, entry, item)
            queue: "deque[Tuple[Any, int]]" = deque([(fs.open_dir(path="/"), root)])
            visited = {root}
            while queue:
                directory, address = queue.popleft()
                for item in directory:
                    name_info = item.info.name
                    name = text(name_info.name)
                    if name in (".", ".."):
                        continue
                    meta = item.info.meta
                    if meta is None:
                        count("no metadata (content unrecoverable)")
                        continue
                    name_allocated = not int(name_info.flags) & int(pytsk3.TSK_FS_NAME_FLAG_UNALLOC)
                    if meta.type in (pytsk3.TSK_FS_META_TYPE_DIR, pytsk3.TSK_FS_META_TYPE_VIRT_DIR):
                        child = int(meta.addr)
                        refs.setdefault(child, []).append((address, name, name_allocated))
                        if child not in visited:
                            visited.add(child)
                            try:
                                queue.append((item.as_directory(), child))
                            except Exception:
                                count("unreadable directory")
                        continue
                    if meta.type not in (pytsk3.TSK_FS_META_TYPE_REG, pytsk3.TSK_FS_META_TYPE_VIRT):
                        count("other object (link, device, socket)")
                        continue
                    allocated = name_allocated and not int(meta.flags) & int(pytsk3.TSK_FS_META_FLAG_UNALLOC)
                    kind = ("metadata file" if meta.type == pytsk3.TSK_FS_META_TYPE_VIRT or name.startswith("$")
                            else "file" if allocated else "deleted file")
                    entry = ImageEntry(self, volume, "", name, int(meta.size), int(meta.addr),
                                       None, None, allocated, kind, index)
                    files.append((address, name, entry, item if alternate_streams else None))

            # Step 2: one path per folder (allocated entry first, then the shortest path).
            prefix = "/" + volume if volume else ""
            paths: Dict[int, Optional[str]] = {root: prefix}

            def resolve(folder: int, trail: frozenset = frozenset()) -> Optional[str]:
                if folder in paths:
                    return paths[folder]
                if folder in trail:
                    return None  # a loop of directory entries
                options = []
                for parent, name, ref_allocated in refs.get(folder, []):
                    base = resolve(parent, trail | {folder})
                    if base is not None:
                        path = "%s/%s" % (base, name)
                        options.append((not ref_allocated, path.count("/"), path))
                best = min(options)[2] if options else None
                # A failure inside a loop is only a failure along this trail (the
                # folder may still be reachable another way), so only paths found
                # and top-level failures are remembered.
                if best is not None or not trail:
                    paths[folder] = best
                return best

            for folder, folder_refs in refs.items():
                count("directory")
                if len(folder_refs) > 1:
                    counts["duplicate folder entry (its files listed once)"] = counts.get(
                        "duplicate folder entry (its files listed once)", 0) + len(folder_refs) - 1
            listed: List[ImageEntry] = []
            for parent, name, entry, item in files:
                base = resolve(parent)
                if base is None:
                    count("unreachable folder")
                    continue
                entry.inner_path = "%s/%s" % (base, name)
                listed.append(entry)
                if item is not None:
                    listed.extend(self._alternate_streams(item, entry.inner_path, name,
                                                          entry.allocated, index, volume))
            listed.sort(key=lambda e: e.inner_path.lower())
            yield from listed

    def _alternate_streams(self, item: Any, path: str, name: str, allocated: bool,
                           index: int, volume: str) -> Iterator[ImageEntry]:
        try:
            attributes = list(item)
        except Exception:
            return
        for attribute in attributes:
            info = attribute.info
            if info.type != pytsk3.TSK_FS_ATTR_TYPE_NTFS_DATA or not info.name:
                continue
            stream = info.name.decode("utf-8", "replace") if isinstance(info.name, bytes) else str(info.name)
            if not stream or stream == "$Data":
                continue
            yield ImageEntry(self, volume, "%s:%s" % (path, stream), "%s:%s" % (name, stream),
                             int(info.size), int(item.info.meta.addr), int(info.type), int(info.id),
                             allocated, "alternate data stream", index)

    def find(self, inner_path: str) -> Optional[ImageEntry]:
        for entry in self.entries():
            if entry.inner_path == inner_path:
                return entry
        return None

    def summary(self) -> Dict[str, Any]:
        return {
            "image": self.path,
            "segments": len(self.segments),
            "size_bytes": self.size,
            "partition_table": self.partition_table,
            "file_systems": [{"volume": v or "(whole image)", "offset": o, "type": t}
                             for v, o, _fs, t in self.file_systems],
            "notes": list(self.notes),
        }

    def close(self) -> None:
        closer = getattr(self._img, "close", None)
        if closer is not None:
            try:
                closer()
            except Exception:
                pass

    def __enter__(self) -> "DiskImage":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()


def space_explanation(image_bytes: int, files_bytes: int) -> str:
    """Why the files inside an image add up to less than the image size."""
    share = 100.0 * files_bytes / image_bytes if image_bytes else 0.0
    return ("The files inside total %.1f%% of the image. The rest of the image is free space, "
            "file slack and file-system structures, which hold no files to hash (Autopsy shows "
            "free space as unallocated space and does not hash it as files); the hash of the whole "
            "image covers every byte." % share)


def list_contents(path: os.PathLike[str] | str) -> Tuple["DiskImage", List[ImageEntry], Dict[str, int]]:
    """Open an image and list its files; the caller closes the returned image."""
    image = DiskImage(path)
    skipped: Dict[str, int] = {}
    entries = list(image.entries(skipped=skipped))
    return image, entries, skipped


def expand_inputs(paths: Sequence[os.PathLike[str] | str], *, open_images: bool = True
                  ) -> Tuple[List[Any], List["DiskImage"], List[Dict[str, Any]]]:
    """Files, folders and disk images -> evidence items for the engine.

    Folders are searched recursively. With ``open_images`` each disk image is
    replaced by the files inside it (the image file itself is not included);
    otherwise images are treated as ordinary files. Returns (items, opened
    images to close afterwards, one summary per image).
    """
    items: List[Any] = []
    images: List[DiskImage] = []
    summaries: List[Dict[str, Any]] = []
    for path in paths:
        path = str(path)
        if os.path.isdir(path):
            candidates = [str(p) for p in sorted(Path(path).rglob("*")) if p.is_file()]
        else:
            candidates = [path]
        for candidate in candidates:
            if open_images and is_later_segment(candidate):
                continue  # read as part of its first segment (.001 / .E01)
            if open_images and is_disk_image(candidate):
                image, entries, skipped = list_contents(candidate)
                images.append(image)
                summary = image.summary()
                summary.update(files=len(entries), skipped=skipped,
                               files_bytes=sum(e.size for e in entries))
                summaries.append(summary)
                items.extend(entries)
            else:
                items.append(candidate)
    return items, images, summaries


# ─────────────────────────────────────────────────────────────────────────────
# Hashing the contents (Hash Files page and hash-list re-checks)
# ─────────────────────────────────────────────────────────────────────────────

ProgressCallback = Optional[Callable[[str, float], None]]
# Engine profile per Hash Files algorithm key (Table 8): Optimized BLAKE3 = C4,
# Standard BLAKE3 = C0, SHA-256 = R2, MD5 = R1.
ALGORITHM_CONFIGURATIONS = {"blake3": "C4", "blake3_standard": "C0", "sha256": "R2", "md5": "R1",
                            "sha1": None}


def hash_image_contents(
    image_path: os.PathLike[str] | str,
    *,
    extra_algorithms: Sequence[str] = (),
    progress: ProgressCallback = None,
    cancel: Any = None,
    session: Any = None,
    only: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Hash every file inside one disk image with the engine, as the Autopsy module does.

    ``only``: hash just these files (their virtual paths, as in the records); used to time the
    algorithms on a sample that fits in memory.

    Optimized BLAKE3 uses configuration C4 (adaptive buffer, batching of files
    below 32 MiB, physical-core threads from 32 MiB); the optional extras use
    C0 (Standard BLAKE3), R2 (SHA-256) and R1 (MD5), each as one more full pass.
    Returns records shaped like ``optimized_blake3.hash_paths`` records.
    """
    from optimized_blake3 import (EngineSession, OperationCancelled, TABLE8_BY_CODE)

    image, entries, skipped = list_contents(image_path)
    if only is not None:
        wanted = set(only)
        entries = [e for e in entries if e.path in wanted]
    own_session = session is None
    session = session or EngineSession()
    extras = [a for a in extra_algorithms if ALGORITHM_CONFIGURATIONS.get(a)]
    algorithms = ["blake3"] + extras
    total = max(1, sum(e.size for e in entries)) * len(algorithms)
    done = 0
    records = []
    for entry in entries:
        records.append({
            "path": entry.path, "name": entry.name, "folder": entry.folder,
            "size_bytes": entry.size, "status": "pending", "error": "", "blake3": "",
            "elapsed_ms": None, "method": "", "inside_image": image.path,
            "inner_path": entry.inner_path, "kind": entry.kind, "allocated": entry.allocated,
        })
    algorithm_seconds: Dict[str, float] = {}
    data_bytes = sum(e.size for e in entries)
    warm = False
    if extras:
        from optimized_blake3 import available_memory_bytes
        free = available_memory_bytes()
        warm = free is None or data_bytes <= free // 2
    if warm:
        total += max(1, data_bytes)          # the untimed read is about one more pass of work
    last_report = [0.0]

    def report(message: str, force: bool = False) -> None:
        now = time.perf_counter()
        if progress and (force or now - last_report[0] >= 0.1):
            last_report[0] = now
            progress(message, min(1.0, done / total))

    try:
        if warm:
            # Untimed read of every file first, so each timed pass starts from the same
            # cache state (as hash_paths does); skipped when the files cannot fit in memory.
            for entry in entries:
                if cancel is not None and cancel.is_set():
                    raise OperationCancelled("hashing cancelled by user")
                try:
                    with entry.open() as stream:
                        while True:
                            chunk = stream.read(8 * 1024 * 1024)
                            if not chunk:
                                break
                            done += len(chunk)
                            report("%s: loading the files into memory" % os.path.basename(image.path))
                except Exception:
                    pass
            done = max(1, data_bytes)
        for algorithm in algorithms:
            pass_started = time.perf_counter()
            configuration = TABLE8_BY_CODE[ALGORITHM_CONFIGURATIONS[algorithm]]
            label = configuration["label"]
            pending = [i for i, r in enumerate(records) if r["status"] in ("pending", "ok")]
            # Hash in groups so progress and cancellation stay responsive.
            for start in range(0, len(pending), 64):
                if cancel is not None and cancel.is_set():
                    raise OperationCancelled("hashing cancelled by user")
                group = pending[start:start + 64]
                try:
                    results = session.hash_set([entries[i] for i in group], configuration)
                except Exception as exc:  # one unreadable file: retry the group one by one
                    results = []
                    for i in group:
                        try:
                            results.extend(session.hash_set([entries[i]], configuration))
                        except Exception as single:
                            results.append({"status": "error", "message": str(single)})
                    if not results:
                        raise exc
                for i, result in zip(group, results):
                    record = records[i]
                    ok = result.get("status") == "ok"
                    if algorithm == "blake3":
                        record.update(status="ok" if ok else "error", blake3=result.get("digest", "") if ok else "",
                                      error="" if ok else str(result.get("message") or "unreadable"),
                                      elapsed_ms=result.get("end_to_end_ms"),
                                      method="%s · inside disk image · %s threads" % (
                                          label, result.get("threads_used", "?")))
                    elif record["status"] == "ok":
                        record[algorithm] = result.get("digest", "") if ok else ""
                        record[algorithm + "_ms"] = result.get("end_to_end_ms")
                        if not ok:
                            record.update(status="error", error="%s: %s" % (label, result.get("message")))
                        elif algorithm == "blake3_standard":
                            record["matches_standard"] = record[algorithm] == record["blake3"]
                            if not record["matches_standard"]:
                                record.update(status="error",
                                              error="Optimized and Standard BLAKE3 digests differ")
                    done += records[i]["size_bytes"]
                if progress:
                    progress("%s · %s: %d of %d files" % (os.path.basename(image.path), label,
                                                         min(start + 64, len(pending)), len(pending)),
                             min(1.0, done / total))
            algorithm_seconds[algorithm] = round(time.perf_counter() - pass_started, 4)
        engine = dict(session.engine_info)
    finally:
        if own_session:
            session.close()
        summary = image.summary()
        image.close()
    summary.update(files=len(records), ok=sum(1 for r in records if r["status"] == "ok"),
                   files_bytes=sum(r["size_bytes"] for r in records), skipped=skipped, engine=engine,
                   algorithm_seconds=algorithm_seconds,
                   explanation=space_explanation(summary["size_bytes"],
                                                 sum(r["size_bytes"] for r in records)))
    return {"image": summary, "files": records, "algorithms": algorithms,
            "algorithm_seconds": algorithm_seconds}


def hash_with_image_contents(
    paths: Sequence[os.PathLike[str] | str],
    *,
    extra_algorithms: Sequence[str] = (),
    include_contents: bool = True,
    pool: Any = None,
    progress: ProgressCallback = None,
    cancel: Any = None,
) -> Dict[str, Any]:
    """Hash Files job: every selected file as before, then the files inside each disk image.

    The disk image file itself is still hashed as one file (the evidence-source
    digest, as in Autopsy). With ``include_contents`` each image's files are
    added to the report (``inside_image`` set), so totals, saved reports and
    hash lists cover them. Images that cannot be read are reported in
    ``disk_images`` with an error; the regular hashing result is kept.
    """
    from optimized_blake3 import hash_paths

    images = [str(Path(p).resolve()) for p in paths
              if include_contents and is_disk_image(p) and not is_later_segment(p)]
    # Progress is shared by the amount of data: the selected files first, then the files
    # inside each image (estimated by the image's size until it is read).
    def size_of(path: str) -> int:
        try:
            return max(1, os.path.getsize(path))
        except OSError:
            return 1

    selected_weight = sum(size_of(str(p)) for p in paths)
    image_weights = [size_of(image) for image in images]
    whole = float(selected_weight + sum(image_weights))
    split = selected_weight / whole

    def first(message: str, fraction: float) -> None:
        if progress:
            progress(message, fraction * split)

    report = hash_paths(paths, extra_algorithms=extra_algorithms, pool=pool, progress=first, cancel=cancel)
    report["disk_images"] = []
    report["image_contents_seconds"] = 0.0
    if not images:
        return report
    import time as _time
    started = _time.perf_counter()
    for number, image in enumerate(images):
        def inner(message: str, fraction: float, n: int = number) -> None:
            if progress:
                before = selected_weight + sum(image_weights[:n])
                progress(message, (before + image_weights[n] * fraction) / whole)
        try:
            contents = hash_image_contents(image, extra_algorithms=extra_algorithms,
                                           progress=inner, cancel=cancel)
        except DiskImageError as exc:
            report["disk_images"].append({"image": image, "error": str(exc), "files": 0, "ok": 0})
            continue
        report["files"].extend(contents["files"])
        report["disk_images"].append(contents["image"])
        totals = report.setdefault("image_algorithm_seconds", {})
        for algorithm, seconds in contents.get("algorithm_seconds", {}).items():
            totals[algorithm] = round(totals.get(algorithm, 0.0) + seconds, 4)
    report["image_contents_seconds"] = round(_time.perf_counter() - started, 4)
    files = report["files"]
    report["file_count"] = len(files)
    report["ok_count"] = sum(1 for r in files if r["status"] == "ok")
    report["error_count"] = report["file_count"] - report["ok_count"]
    report["total_bytes"] = sum(r["size_bytes"] for r in files if r["status"] == "ok")
    return report


def verify_virtual_entries(entries: Sequence[Dict[str, Any]], algorithm: str,
                           cancel: Any = None) -> Dict[str, Tuple[str, str, str]]:
    """Re-hash ``image::inner`` entries of a hash list; returns path -> (digest, status, error)."""
    from optimized_blake3 import EngineSession, TABLE8_BY_CODE

    code = ALGORITHM_CONFIGURATIONS.get(algorithm)
    actual: Dict[str, Tuple[str, str, str]] = {}
    if not code:
        for entry in entries:
            actual[entry["path"]] = ("", "error", "%s is not available for files inside images" % algorithm)
        return actual
    by_image: Dict[str, List[Dict[str, Any]]] = {}
    for entry in entries:
        by_image.setdefault(split_virtual_path(entry["path"])[0], []).append(entry)
    with EngineSession() as session:
        for image_path, wanted in by_image.items():
            try:
                image, listed, _skipped = list_contents(image_path)
            except Exception as exc:
                for entry in wanted:
                    actual[entry["path"]] = ("", "error", str(exc))
                continue
            try:
                index = {item.inner_path: item for item in listed}
                for entry in wanted:
                    if cancel is not None and cancel.is_set():
                        break
                    item = index.get(split_virtual_path(entry["path"])[1])
                    if item is None:
                        continue  # reported as missing by the caller
                    result = session.hash_set([item], TABLE8_BY_CODE[code])[0]
                    actual[entry["path"]] = (result.get("digest", ""), result.get("status", "error"),
                                             str(result.get("message") or ""))
            finally:
                image.close()
    return actual
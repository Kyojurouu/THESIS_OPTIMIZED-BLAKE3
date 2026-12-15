# -*- coding: utf-8 -*-
"""Autopsy 4.x / Jython 2.7 ingest module for the optimized BLAKE3 engine.

Implements the Autopsy integration of thesis Chapter 3 (Sections 3.4-3.5):

* a file ingest module and a data source ingest module registered by one
  factory; each instance starts the external engine (optimized_blake3_hasher.exe,
  built from dev/optimized_blake3.py) once and talks to it over a persistent
  data stream;
* a per-job configuration selected in the ingest settings panel: C0 baseline,
  C1 buffer sizing only, C2 batching only, C3 threading only, C4 full optimized
  implementation, R1 MD5 and R2 SHA-256 (Table 8), plus a trial-block number;
* adaptive transfer buffers (Table 7) with read-ahead for inputs of 32 MiB and
  above (C1, C4), batches of up to 32 files below 32 MiB (C2, C4), and
  individual requests for files of 32 MiB and above;
* an untimed warm-up read of every file and of the evidence source before the
  timed request, so the evaluated pass does not pay a cold cache;
* bounded memory on large images: files are hashed and verified in groups of
  BLAKE3_PENDING_CHUNK, artifact data waits in a spool file on disk instead of
  in memory, and progress is posted to the Ingest Inbox;
* exact byte-count and digest-format validation, the empty-input test vector,
  a batch probe and a profile probe at startup, and engine restart on failure;
* optional verification passes after hashing (baseline BLAKE3, MD5, SHA-256 in
  separate full passes) and comparison with hashes stored by Autopsy;
* BLAKE3 Hash (Optimized) artifacts posted after the data source analysis, an
  HTML/JSON report in the case Reports folder, and one row per run appended to
  a trials CSV analyzed by dev/benchmark_blake3.py (``autopsy`` command).

Test switches (environment variables, tuning only):
  BLAKE3_STREAM_THREADS  cap the engine's native threads (passed as --threads)
  BLAKE3_READ_AHEAD      0 turns read-ahead off
  BLAKE3_BUFFER_TIERS    six buffer sizes replacing Table 7
  BLAKE3_FILE_CACHE_WARMUP  0 turns the per-file warm-up read off
  BLAKE3_STALL_TIMEOUT   seconds without progress before the engine is
                         restarted (300)
  BLAKE3_PAD_LIMIT       largest unread remainder sent as zeros to keep the
                         data stream in step after a read error (64 MiB)
  BLAKE3_WARMUP_MAX_BYTES  largest input given an untimed warm-up read
                         (default: half of physical memory)
  BLAKE3_EVIDENCE_WARMUP_MAX_BYTES  largest evidence source given an untimed
                         warm-up read (default: physical memory)
  BLAKE3_DIRECT_EVIDENCE_READ  0 = always stream the evidence source through
                         Autopsy; 1 (default) = the engine reads a raw
                         single-file image (.dd, .raw, .img ...) directly
  BLAKE3_PENDING_CHUNK   files each ingest thread holds before hashing and
                         verifying them as one group (2000); memory only,
                         batching still follows Table 8 (32 files per request)
  BLAKE3_PROGRESS_INTERVAL  seconds between progress messages in the Ingest
                         Inbox (300; 0 turns them off)
  BLAKE3_LIVE_POST_INTERVAL  seconds between live postings of hashed files to
                         "Optimized BLAKE3" during ingest (5; 0 = only at the end)

  BLAKE3_POST_ARTIFACTS  0 = do not post BLAKE3 artifacts to the case (for
                         repeated trial runs on one case; timings unaffected)
  BLAKE3_FILE_LIST_CSV   0 = do not write the full per-file list CSV
  BLAKE3_REPORT_SAMPLE_ROWS / BLAKE3_REPORT_PROBLEM_ROWS  rows listed in the
                         HTML per-file table (1000 hashed files / 20000 problems)

5.6.1: Java exceptions from Autopsy (TskCoreException on damaged deleted
files) are caught like Python exceptions (_CATCHABLE), and stopping an engine
kills its whole process tree (PyInstaller launcher and engine child).
5.6.2: report and trials-CSV figures come from running totals kept for every
file (no 100,000-row limit); the evidence-source result is always kept; the
HTML lists problem files plus a sample, and every file goes to a CSV next to
the report; artifact posting can be turned off for trial runs; the trials CSV
also records the verification-pass totals.

Install this file, optimized_blake3_hasher.exe and autopsy-logo.png together in
one Autopsy Python module directory.
"""

import csv
import datetime
import json
import os
import Queue
import shutil
import threading
import time
import traceback

from java.io import BufferedReader
from java.io import File as JFile
from java.io import FileInputStream
from java.io import InputStreamReader
from java.awt import Desktop
from java.lang import ProcessBuilder
from java.lang import String as JString
from java.lang import System
from java.lang import Exception as JavaException
from java.security import MessageDigest
from java.util import ArrayList
from java.util import Vector
from java.beans import PropertyChangeListener
from jarray import zeros
from javax.swing import BoxLayout
from javax.swing import JCheckBox
from javax.swing import JComboBox
from javax.swing import JLabel
from javax.swing import JOptionPane
from javax.swing import JSpinner
from javax.swing import SpinnerNumberModel
from javax.swing import SwingUtilities

from org.sleuthkit.autopsy.casemodule import Case
from org.sleuthkit.autopsy.ingest import DataSourceIngestModule
from org.sleuthkit.autopsy.ingest import FileIngestModule
from org.sleuthkit.autopsy.ingest import GenericIngestModuleJobSettings
from org.sleuthkit.autopsy.ingest import IngestMessage
from org.sleuthkit.autopsy.ingest import IngestModule
from org.sleuthkit.autopsy.ingest import IngestModuleFactoryAdapter
from org.sleuthkit.autopsy.ingest import IngestModuleIngestJobSettingsPanel
from org.sleuthkit.autopsy.ingest import IngestManager
from org.sleuthkit.autopsy.ingest import IngestServices
from org.sleuthkit.datamodel import BlackboardAttribute
from org.sleuthkit.datamodel import TskData


# Jython does not catch Java exceptions with a plain Python Exception handler.
# Autopsy's AbstractFile.read() throws org.sleuthkit.datamodel.TskCoreException
# (a Java exception) for deleted, damaged files it cannot extract (for example
# "ntfs_uncompress_compunit: Phrase token offset is too large"). Every handler in
# this module therefore catches _CATCHABLE, so such a read error is recorded as an
# unreadable file instead of escaping in the middle of an engine request.
# java.lang.Error (e.g. OutOfMemoryError) is deliberately not included.
_CATCHABLE = (Exception, JavaException)

MODULE_NAME = "Optimized BLAKE3 Hasher"
MODULE_VERSION = "5.7.0"
MODULE_BUILD = "2026-12-08-report-redesign-r1"
KNOWN_EMPTY = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"


def _environment_integer(name, default_value, minimum=1):
    try:
        return max(int(minimum), int(os.environ.get(name, str(default_value))))
    except _CATCHABLE:
        return max(int(minimum), int(default_value))


COMPARISON_SAMPLE_LIMIT = _environment_integer(
    "BLAKE3_COMPARISON_SAMPLE_LIMIT", 10
)
INTEGRITY_SAMPLE_LIMIT = _environment_integer(
    "BLAKE3_INTEGRITY_SAMPLE_LIMIT", 3
)
PERFORMANCE_MIN_BYTES = _environment_integer(
    "BLAKE3_PERFORMANCE_MIN_BYTES", 16 * 1024 * 1024
)
PERFORMANCE_MIN_TOTAL_BYTES = _environment_integer(
    "BLAKE3_PERFORMANCE_MIN_TOTAL_BYTES", 64 * 1024 * 1024
)
COMPARE_EVERY_FILE = (
    os.environ.get("BLAKE3_COMPARE_EVERY_FILE", "1").strip().lower()
    in ("1", "true", "yes", "on")
)
POST_ALL_FILE_ARTIFACTS = (
    os.environ.get("BLAKE3_POST_ALL_FILE_ARTIFACTS", "1").strip().lower()
    in ("1", "true", "yes", "on")
)
# Report rows kept in memory for the HTML per-file table only. Every total in
# the report and the trials CSV comes from running totals kept for every file
# (_add_to_totals), and every file is written to the file list CSV.
REPORT_SAMPLE_ROWS = _environment_integer("BLAKE3_REPORT_SAMPLE_ROWS", 1000, minimum=0)
REPORT_PROBLEM_ROWS = _environment_integer("BLAKE3_REPORT_PROBLEM_ROWS", 20000, minimum=0)
MAX_REPORT_ROWS = REPORT_SAMPLE_ROWS + REPORT_PROBLEM_ROWS
# Trial runs re-ingest the same case many times; posting one artifact per file
# per run would grow the case database each time. Off (0) skips posting only.
POST_ARTIFACTS = (
    os.environ.get("BLAKE3_POST_ARTIFACTS", "1").strip().lower()
    not in ("0", "false", "no", "off")
)
FILE_LIST_CSV = (
    os.environ.get("BLAKE3_FILE_LIST_CSV", "1").strip().lower()
    not in ("0", "false", "no", "off")
)
EVIDENCE_CACHE_WARMUP = (
    os.environ.get("BLAKE3_EVIDENCE_CACHE_WARMUP", "1").strip().lower()
    not in ("0", "false", "no", "off")
)
# Untimed read of every file just before its timed request, so the evaluated
# pass does not pay a cold cache while the later verification passes read
# from memory (the file-level counterpart of the evidence warm-up, Section 3.5).
# Turn off (0) for everyday casework, where only the digests matter.
FILE_CACHE_WARMUP = (
    os.environ.get("BLAKE3_FILE_CACHE_WARMUP", "1").strip().lower()
    not in ("0", "false", "no", "off")
)
# Adaptive-buffer configurations (C1, C4): for inputs of BLAKE3_SMALL_FILE_LIMIT
# and above, a second thread reads the next chunk from Autopsy while the current
# one is written to the engine, the streamed counterpart of the engine's
# background-read path (optimized_blake3._pipelined_update). Same variable and
# default as optimized_blake3.READ_AHEAD.
READ_AHEAD = (
    os.environ.get("BLAKE3_READ_AHEAD", "0").strip().lower()
    not in ("0", "false", "no", "off")
)
READ_AHEAD_DEPTH = 3
# Test switch: cap the engine's native threads (0 = Table 7 policy). Passed to
# the engine as --threads, an option every engine build supports.
STREAM_THREADS = _environment_integer("BLAKE3_STREAM_THREADS", 0, minimum=0)

# ── Recovery settings ───────────────────────────────────────────────────────
# A request that makes no progress (no bytes written to the engine, no result
# read back) for this many seconds is treated as stalled: a watchdog kills the
# engine, which unblocks the waiting call, and the engine is restarted.
STALL_TIMEOUT_S = _environment_integer("BLAKE3_STALL_TIMEOUT", 300, minimum=10)
# When Autopsy cannot read part of an input, the rest of the declared size (up
# to this limit) is sent as zeros so the engine finishes the request and the
# data stream stays in step. That digest is discarded and the input is
# reported as unreadable. Larger remainders restart the engine instead.
PAD_LIMIT_BYTES = _environment_integer(
    "BLAKE3_PAD_LIMIT", 64 * 1024 * 1024, minimum=0)
# After this many failed restarts in a row the engine is marked unavailable and
# every later request fails at once, so the ingest job still finishes.
MAX_RESTART_FAILURES = 3
# Bridge errors that mean "Autopsy could not read the content".
UNREADABLE_PREFIXES = ("SHORT_READ", "AUTOPSY_READ_ERROR", "AUTOPSY_READ_TIMEOUT")


def _physical_memory_bytes():
    try:
        from java.lang.management import ManagementFactory
        bean = ManagementFactory.getOperatingSystemMXBean()
        for name in ("getTotalMemorySize", "getTotalPhysicalMemorySize"):
            method = getattr(bean, name, None)
            if method is not None:
                value = int(method())
                if value > 0:
                    return value
    except _CATCHABLE:
        pass
    return None


# A warm-up read only helps when the data fits in memory. A 500 GB image is
# read from disk again by the timed pass anyway, so warming it only doubles the
# reading time. Inputs above this size skip the warm-up.
_PHYSICAL_MEMORY = _physical_memory_bytes()
WARMUP_MAX_BYTES = _environment_integer(
    "BLAKE3_WARMUP_MAX_BYTES",
    (_PHYSICAL_MEMORY // 2) if _PHYSICAL_MEMORY else 8 * 1024 * 1024 * 1024,
    minimum=0)
# Evidence-source (whole-disk) warm-up limit. Without the warm-up, only the
# evaluated pass starts cold: an image that cannot be warmed under the per-file
# limit above but still (partly) fits in memory is loaded into the file cache by
# that evaluated pass, and the verification passes that follow then read it from
# memory. With a warm-up, every timed pass follows a full read of the same image
# and starts from the same cache state. The warm-up is skipped only when the
# image is larger than physical memory. Per-file warm-ups are unchanged.
EVIDENCE_WARMUP_MAX_BYTES = _environment_integer(
    "BLAKE3_EVIDENCE_WARMUP_MAX_BYTES",
    _PHYSICAL_MEMORY if _PHYSICAL_MEMORY else 16 * 1024 * 1024 * 1024,
    minimum=0)

# ── Direct read of the evidence source (whole disk image) ───────────────────
# Streamed through Autopsy, a disk image reaches the engine at the speed of
# Content.read() over JNI plus the data stream (about 800 MiB/s on the test
# computer), whatever the algorithm: every pass, MD5 included, then takes about
# the same time, and multithreading only adds its overhead. For a raw
# single-file image, whose bytes are exactly the data source's bytes, the engine
# instead opens the image file itself and hashes it the way the standalone tool
# hashes a large file (Table 7 buffer, memory-mapped windows or background
# reads, all physical cores for Optimized BLAKE3). Every timed pass of the
# evidence source (the evaluated pass and the standard BLAKE3, MD5 and SHA-256
# verification passes) reads the same way, so the comparison stays fair. The
# untimed warm-up is still streamed through Autopsy, and its digest must equal
# the direct digest. E01, split, VHD/VMDK and other images are streamed as before.
DIRECT_EVIDENCE_READ = (
    os.environ.get("BLAKE3_DIRECT_EVIDENCE_READ", "1").strip().lower()
    not in ("0", "false", "no", "off")
)
RAW_IMAGE_EXTENSIONS = (".dd", ".raw", ".img", ".bin", ".iso", ".001")
# BLAKE3 of b"abc" (published vector); used to probe for direct file reads.
KNOWN_ABC = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
# A direct read sends no bytes over the data stream until its result, so the
# stall watchdog allows the request this many bytes per second of progress.
DIRECT_READ_MIN_RATE = 25 * 1024 * 1024

# ── Batch IPC tunables ───────────────────────────────────────────────────────
# Number of small files queued per ingest thread before flushing one IPC batch.
# Each ingest thread holds its own queue so total in-flight = BATCH_WINDOW × threads.
# Same variable and default as optimized_blake3.BATCH_WINDOW (engine and app).
BATCH_WINDOW = _environment_integer("BLAKE3_BATCH_WINDOW", 32)
# ── Memory bound for large images ────────────────────────────────────────────
# Each file ingest thread holds at most this many queued files. When the queue
# is full, those files get their evaluated pass and, straight after, their
# verification passes; then their memory is released. This is not the Table 8
# batch: inside every group, files below BLAKE3_SMALL_FILE_LIMIT are still sent
# BATCH_WINDOW per request, and a partly filled batch carries over to the next
# group, so batches are only partial at the very end, as before.
PENDING_CHUNK_FILES = _environment_integer("BLAKE3_PENDING_CHUNK", 2000)
# Seconds between Ingest Inbox progress messages (0 = none).
PROGRESS_INTERVAL_S = _environment_integer("BLAKE3_PROGRESS_INTERVAL", 300, minimum=0)
# Seconds between live postings of hashed files to "Optimized BLAKE3" in Data
# Artifacts while the ingest job is still running (0 = post only at the end).
LIVE_POST_INTERVAL_S = _environment_integer("BLAKE3_LIVE_POST_INTERVAL", 5, minimum=0)
# Files at or above this size bypass the batch queue and use the single-file
# path so they can benefit from native tree parallelism in the sidecar.
# Must match BLAKE3_SMALL_FILE_LIMIT set on the sidecar process.
_SMALL_FILE_LIMIT = _environment_integer(
    "BLAKE3_SMALL_FILE_LIMIT", 32 * 1024 * 1024
)
BATCH_MAX_BYTES = _SMALL_FILE_LIMIT
# Baseline / non-adaptive transfer buffer (Tables 6 and 8).
FIXED_TRANSFER_BYTES = 1024 * 1024
# Reusable buffer of each Table 7 size tier, in tier order:
# <512 KiB, 512 KiB-<4 MiB, 4 MiB-<32 MiB, 32 MiB-<128 MiB, 128 MiB-<1 GiB, >=1 GiB.
TABLE7_BUFFER_TIERS = (64 * 1024, 256 * 1024, 512 * 1024,
                       2 * 1024 * 1024, 8 * 1024 * 1024, 16 * 1024 * 1024)


def _parse_buffer_tiers(text):
    """BLAKE3_BUFFER_TIERS: six sizes for the six Table 7 tiers (tuning only).

    Same rules as optimized_blake3.parse_buffer_tiers, so the module and the
    engine always pick the same tiers: bytes or K/M suffixes, e.g.
    "64K,256K,512K,1M,1M,1M"; empty means Table 7; an invalid value falls
    back to Table 7 and returns a message. Digests are unaffected.
    """
    if not text or not str(text).strip():
        return TABLE7_BUFFER_TIERS, ""
    try:
        values = []
        for part in str(text).split(","):
            part = part.strip().upper()
            scale = 1
            if part.endswith("K"):
                scale, part = 1024, part[:-1]
            elif part.endswith("M"):
                scale, part = 1024 * 1024, part[:-1]
            values.append(int(part) * scale)
        if len(values) != 6 or [v for v in values
                                if v < 1024 or v > 256 * 1024 * 1024]:
            raise ValueError("expected six sizes between 1 KiB and 256 MiB")
        return tuple(values), ""
    except _CATCHABLE as exc:
        return TABLE7_BUFFER_TIERS, "BLAKE3_BUFFER_TIERS ignored (%s); Table 7 used" % exc


BUFFER_TIERS, BUFFER_TIERS_ERROR = _parse_buffer_tiers(
    os.environ.get("BLAKE3_BUFFER_TIERS", ""))

# Autopsy transfer cap (Chapter 4 finding): reading Autopsy content through
# JNI and sending it to the engine was slower with 2-16 MiB blocks than with
# 1 MiB blocks, so data streamed from Autopsy is sent in blocks of at most
# 1 MiB. The engine's own read buffer still follows Table 7.
# BLAKE3_STREAM_BUFFER_CAP=0 sends full Table 7 blocks (testing only).
STREAM_BUFFER_CAP = _environment_integer(
    "BLAKE3_STREAM_BUFFER_CAP", 1024 * 1024, minimum=0)

def _tier_size_text(size):
    if size >= 1024 * 1024 and size % (1024 * 1024) == 0:
        return "%d MiB" % (size // (1024 * 1024))
    if size % 1024 == 0:
        return "%d KiB" % (size // 1024)
    return "%d bytes" % size


def _describe_buffer_tiers(tiers=None):
    """Same wording as optimized_blake3.describe_buffer_tiers (main_app.py)."""
    tiers = tuple(BUFFER_TIERS if tiers is None else tiers)
    if tiers == TABLE7_BUFFER_TIERS:
        return "Table 7: 64 KiB to 16 MiB"
    return "BLAKE3_BUFFER_TIERS override, not Table 7: " + " / ".join(
        [_tier_size_text(value) for value in tiers])


def _buffer_tiers_csv_value():
    if tuple(BUFFER_TIERS) == TABLE7_BUFFER_TIERS:
        value = "table7"
    else:
        value = " ".join([str(size) for size in BUFFER_TIERS])
    if STREAM_BUFFER_CAP:
        value += " cap%d" % STREAM_BUFFER_CAP
    return value

# ── Thesis Table 8: configurations selectable per ingest job ─────────────────
CONFIGURATIONS = {
    "C0": {"label": "C0 Baseline BLAKE3", "profile": "blake3_baseline",
           "adaptive_buffer": False, "batching": False, "algorithm": "BLAKE3"},
    "C1": {"label": "C1 Buffer sizing only", "profile": "blake3_buffer_only",
           "adaptive_buffer": True, "batching": False, "algorithm": "BLAKE3"},
    "C2": {"label": "C2 Batching only", "profile": "blake3_baseline",
           "adaptive_buffer": False, "batching": True, "algorithm": "BLAKE3"},
    "C3": {"label": "C3 Threading only", "profile": "blake3_threads_only",
           "adaptive_buffer": False, "batching": False, "algorithm": "BLAKE3"},
    "C4": {"label": "C4 Full optimized implementation", "profile": "blake3_optimized",
           "adaptive_buffer": True, "batching": True, "algorithm": "BLAKE3"},
    "R1": {"label": "R1 MD5 (reference)", "profile": "md5",
           "adaptive_buffer": False, "batching": False, "algorithm": "MD5"},
    "R2": {"label": "R2 SHA-256 (reference)", "profile": "sha256",
           "adaptive_buffer": False, "batching": False, "algorithm": "SHA-256"},
}
CONFIGURATION_ORDER = ("C0", "C1", "C2", "C3", "C4", "R1", "R2")
DEFAULT_CONFIGURATION = "C4"
# Verification passes run after hashing (Section 3.5), in this order.
VERIFICATION_PROFILES = (
    ("baseline_blake3", "blake3_baseline"),
    ("md5", "md5"),
    ("sha256", "sha256"),
)
DIGEST_LENGTHS = {
    "blake3_baseline": 64, "blake3_buffer_only": 64, "blake3_threads_only": 64,
    "blake3_optimized": 64, "md5": 32, "sha256": 64,
}
EMPTY_DIGESTS = {
    "md5": "d41d8cd98f00b204e9800998ecf8427e",
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
}
SETTING_CONFIGURATION = "configuration"
SETTING_TRIAL_BLOCK = "trial_block"
SETTING_VERIFICATION = "verification_passes"
TRIALS_CSV = os.environ.get("BLAKE3_TRIALS_CSV", "").strip()
# One row per data source per ingest run; analyzed by
# dev/benchmark_blake3.py autopsy <csv>.
AUTOPSY_TRIAL_COLUMNS = (
    "timestamp_utc", "case", "data_source", "data_source_size_bytes",
    "configuration", "configuration_label", "trial_block", "ingest_threads",
    "verification_passes", "files_hashed", "files_error", "files_skipped",
    "readable_files", "completeness_percent", "digest_agreement_percent",
    "bytes_hashed", "file_hashing_ms", "file_engine_ms", "throughput_mib_s",
    "cpu_mean_percent", "cpu_samples", "peak_rss_mib",
    "evidence_status", "evidence_ms", "evidence_throughput_mib_s",
    "evidence_cpu_percent", "evidence_peak_rss_mib",
    "physical_cores", "module_version", "engine_sha256",
    # Added in 5.1.0 (new columns start a new versioned CSV file, see
    # _append_trial_rows): "table7" unless BLAKE3_BUFFER_TIERS was set, so
    # tuning runs can never be pooled with Table 7 trials by accident.
    "buffer_tiers",
    # Added in 5.5.0: recovery counters, so a run that needed an engine
    # restart or a batch re-send can be excluded from the trials.
    "engine_restarts", "batch_fallbacks", "unreadable_items",
    # Added in 5.6.2: verification-pass totals over the same run, so each run
    # also gives baseline BLAKE3 (the C0 profile), MD5 and SHA-256 figures.
    "verified_files",
    "baseline_blake3_ms", "baseline_blake3_mib_s",
    "md5_ms", "md5_mib_s", "sha256_ms", "sha256_mib_s",
    "evidence_baseline_blake3_ms", "evidence_md5_ms", "evidence_sha256_ms",
    "artifacts_posted",
)
# Columns of the per-file list CSV written next to the report (every file).
FILE_LIST_COLUMNS = (
    "data_source_id", "source_kind", "object_id", "name", "category", "size_bytes",
    "status", "error", "reason", "digest", "baseline_blake3_digest",
    "baseline_blake3_matches", "md5", "sha256", "md5_matches_autopsy",
    "sha256_matches_autopsy", "end_to_end_elapsed_ms", "engine_elapsed_ms",
    "baseline_blake3_elapsed_ms", "md5_elapsed_ms", "sha256_elapsed_ms",
    "batch_mode", "threads_used", "transfer_buffer", "chunk_size",
    # Added in 5.7.0 so the standalone application can group the per-file
    # results of each run by configuration (results by category and size range).
    "data_source_name", "configuration", "trial_block",
)


def _transfer_buffer(size_bytes, adaptive=True):
    """Bytes read from Autopsy per write to the engine.

    Fixed 1 MiB for non-adaptive configurations; otherwise the Table 7 tier,
    capped at STREAM_BUFFER_CAP for data streamed from Autopsy.
    """
    if not adaptive:
        return FIXED_TRANSFER_BYTES
    tier = _adaptive_buffer(size_bytes)
    return min(tier, STREAM_BUFFER_CAP) if STREAM_BUFFER_CAP else tier


def _uses_read_ahead(size_bytes, adaptive_transfer):
    """Read-ahead applies only to the adaptive buffer (C1, C4) on large inputs."""
    return bool(READ_AHEAD and adaptive_transfer and int(size_bytes) >= _SMALL_FILE_LIMIT)


class _Cancelled(Exception):
    def __init__(self, offset):
        Exception.__init__(self, "CANCELLED")
        self.offset = offset


class _ReadFailure(Exception):
    """Autopsy could not supply the declared bytes (read error or short read)."""

    def __init__(self, offset, detail):
        Exception.__init__(self, detail)
        self.offset = offset
        self.detail = detail


class _PipeError(Exception):
    """The data stream to the engine failed or the engine stopped answering."""


def _is_cancelled(context):
    if context is None:
        return False
    try:
        return bool(context.isJobCancelled())
    except _CATCHABLE:
        return False


def _warmup_allowed(enabled, size_bytes, limit=None):
    limit = WARMUP_MAX_BYTES if limit is None else limit
    return bool(enabled) and 0 < int(size_bytes) <= limit


def _warm_content(sidecar, content, size_bytes):
    """Untimed read of one file so its timed request starts from a warm cache.

    Never raises: a failed or skipped warm-up only means the timed read is
    cold. Skipped for inputs larger than WARMUP_MAX_BYTES.
    """
    if not _warmup_allowed(FILE_CACHE_WARMUP, size_bytes):
        return False
    buffer = sidecar._buffer(FIXED_TRANSFER_BYTES)
    offset = 0
    try:
        while offset < size_bytes:
            count = content.read(buffer, offset, min(len(buffer), size_bytes - offset))
            if count <= 0:
                break
            offset += count
    except _CATCHABLE:
        return False
    return True


def _normalize_configuration(value):
    code = str(value or "").strip().upper()[:2]
    return code if code in CONFIGURATIONS else DEFAULT_CONFIGURATION


def _job_settings(settings):
    """Configuration, trial block and verification flag for one ingest job.

    Read from the ingest settings panel, else from the BLAKE3_CONFIGURATION /
    BLAKE3_TRIAL_BLOCK / BLAKE3_VERIFICATION_PASSES environment variables,
    else the defaults (C4, 0 = not a measured trial, verification on).
    """
    def read(key, env_name, default):
        value = None
        try:
            if settings is not None:
                value = settings.getSetting(key)
        except _CATCHABLE:
            value = None
        if value in (None, ""):
            value = os.environ.get(env_name, "")
        return value if value not in (None, "") else default

    code = _normalize_configuration(
        read(SETTING_CONFIGURATION, "BLAKE3_CONFIGURATION", DEFAULT_CONFIGURATION))
    try:
        block = max(0, int(str(read(SETTING_TRIAL_BLOCK, "BLAKE3_TRIAL_BLOCK", "0"))))
    except _CATCHABLE:
        block = 0
    verify = str(read(SETTING_VERIFICATION, "BLAKE3_VERIFICATION_PASSES", "true")
                 ).strip().lower() in ("1", "true", "yes", "on")
    return {"configuration": code, "trial_block": block, "verification_passes": verify}


def _number(value):
    try:
        if value in (None, "", "N/A"):
            return None
        return float(value)
    except _CATCHABLE:
        return None


def _run_cpu_mean(rows, cpu_key="cpu_utilization_percent", samples_key="cpu_samples"):
    """Equation 5 over a whole run: the mean of every psutil sample of every request.

    Each request reports the mean of its own samples and how many there were,
    so the run-level mean is the sample-count-weighted mean of the requests.
    """
    total = 0.0
    count = 0
    for row in rows:
        cpu = _number(row.get(cpu_key))
        if cpu is None:
            continue
        samples = _number(row.get(samples_key))
        samples = int(samples) if samples and samples > 0 else 1
        total += cpu * samples
        count += samples
    return (total / count if count else None), count


# (prefix, elapsed key, CPU key, CPU-samples key, peak-RSS key) per pass.
_ALGORITHM_KEYS = (
    ("optimized", "end_to_end_elapsed_ms", "cpu_utilization_percent",
     "cpu_samples", "peak_rss_mb"),
    ("baseline_blake3", "baseline_blake3_elapsed_ms",
     "baseline_blake3_cpu_utilization_percent", "baseline_blake3_cpu_samples",
     "baseline_blake3_peak_rss_mb"),
    ("md5", "md5_elapsed_ms", "md5_cpu_utilization_percent", "md5_cpu_samples",
     "md5_peak_rss_mb"),
    ("sha256", "sha256_elapsed_ms", "sha256_cpu_utilization_percent",
     "sha256_cpu_samples", "sha256_peak_rss_mb"),
)


def _new_algorithm_totals():
    return {"files": 0, "bytes": 0, "ms": 0.0, "engine_ms": 0.0, "cpu_weighted": 0.0,
            "cpu_samples": 0, "rss_max": None, "batch_files": 0}


def _new_totals(source_id, name):
    totals = {
        "data_source_id": source_id, "data_source_name": name,
        "ok": 0, "error": 0, "skipped": 0, "unreadable": 0,
        "short_read_skips": 0, "digest_validation_errors": 0,
        "categories": {}, "skip_reasons": {},
        "buffer_checked": 0, "buffer_mismatches": 0,
        "baseline_matches": 0, "baseline_mismatches": 0, "integrity_comparisons": 0,
        "verified": 0, "matching": 0,
        "reference_counts": {"md5": 0, "sha256": 0},
        "autopsy": {"md5": {"available": 0, "matches": 0, "mismatches": 0},
                    "sha256": {"available": 0, "matches": 0, "mismatches": 0}},
        "physical_cores": 0,
        # Files with an accepted evaluated digest (status ok, or flagged later
        # by a verification mismatch): the basis of the trials-CSV figures.
        "digest": _new_algorithm_totals(),
        "algorithms": {},
    }
    for prefix, _elapsed, _cpu, _samples, _rss in _ALGORITHM_KEYS:
        totals["algorithms"][prefix] = _new_algorithm_totals()
    return totals


def _add_algorithm(algorithm, row, size, elapsed_key, cpu_key, samples_key, rss_key):
    algorithm["files"] += 1
    algorithm["bytes"] += size
    algorithm["ms"] += _number(row.get(elapsed_key)) or 0.0
    if elapsed_key == "end_to_end_elapsed_ms":
        algorithm["engine_ms"] += _number(row.get("engine_elapsed_ms")) or 0.0
    cpu = _number(row.get(cpu_key))
    if cpu is not None:
        samples = _number(row.get(samples_key))
        samples = int(samples) if samples and samples > 0 else 1
        algorithm["cpu_weighted"] += cpu * samples
        algorithm["cpu_samples"] += samples
    rss = _number(row.get(rss_key))
    if rss is not None and (algorithm["rss_max"] is None or rss > algorithm["rss_max"]):
        algorithm["rss_max"] = rss
    if row.get("batch_mode"):
        algorithm["batch_files"] += 1


def _add_to_totals(stats, row):
    """Update the running totals with one file row; caller holds _JOBS_LOCK.

    Every figure in the report and the trials CSV is computed from these
    totals, so they cover every file however many report rows are kept.
    """
    source_id = row.get("data_source_id")
    all_totals = stats.setdefault("totals", {})
    key = str(source_id)
    totals = all_totals.get(key)
    if totals is None:
        totals = all_totals[key] = _new_totals(source_id, row.get("data_source_name", ""))
    status = row.get("status")
    size = int(row.get("size_bytes", 0) or 0)
    error_text = str(row.get("error", "") or "")
    if status == "ok":
        totals["ok"] += 1
        category = str(row.get("category", "Other"))
        totals["categories"][category] = totals["categories"].get(category, 0) + 1
        for name in ("md5", "sha256"):
            if row.get(name):
                totals["reference_counts"][name] += 1
            if row.get("autopsy_" + name):
                totals["autopsy"][name]["available"] += 1
            state = row.get(name + "_matches_autopsy")
            if state is True:
                totals["autopsy"][name]["matches"] += 1
            elif state is False:
                totals["autopsy"][name]["mismatches"] += 1
        if row.get("baseline_blake3_matches") is True:
            totals["baseline_matches"] += 1
        if row.get("baseline_blake3_status") == "ok":
            totals["integrity_comparisons"] += 1
        engine_chunk = _number(row.get("chunk_size"))
        code = _normalize_configuration(row.get("configuration"))
        if CONFIGURATIONS[code]["adaptive_buffer"]:
            expected_chunk = _adaptive_buffer(size)
        else:
            expected_chunk = _number(row.get("transfer_buffer"))
        if engine_chunk is not None and expected_chunk is not None:
            totals["buffer_checked"] += 1
            if int(engine_chunk) != int(expected_chunk):
                totals["buffer_mismatches"] += 1
    elif status == "skipped":
        totals["skipped"] += 1
        reason = str(row.get("reason", "OTHER"))
        totals["skip_reasons"][reason] = totals["skip_reasons"].get(reason, 0) + 1
        if "fewer bytes" in reason:
            totals["short_read_skips"] += 1
    else:
        totals["error"] += 1
        if error_text == "byte-count/digest validation failed":
            totals["digest_validation_errors"] += 1
    if error_text.startswith(UNREADABLE_PREFIXES):
        totals["unreadable"] += 1
    if row.get("baseline_blake3_status") == "ok" and row.get("baseline_blake3_matches") is False:
        totals["baseline_mismatches"] += 1
    totals["physical_cores"] = max(
        totals["physical_cores"], int(_number(row.get("physical_cores")) or 0))
    if row.get("digest"):
        _add_algorithm(totals["digest"], row, size, *_ALGORITHM_KEYS[0][1:])
        if row.get("baseline_blake3_status") == "ok":
            totals["verified"] += 1
            if row.get("baseline_blake3_matches") is True:
                totals["matching"] += 1
    for prefix, elapsed_key, cpu_key, samples_key, rss_key in _ALGORITHM_KEYS:
        if prefix == "optimized":
            included = status == "ok"
        else:
            included = row.get(prefix + "_status") == "ok"
        if included:
            _add_algorithm(totals["algorithms"][prefix], row, size,
                           elapsed_key, cpu_key, samples_key, rss_key)


try:
    _NUMBER_TYPES = (int, long, float)  # noqa: F821 (Jython 2.7 has long)
except NameError:
    _NUMBER_TYPES = (int, float)


def _merge_totals(all_totals):
    """One totals dict for every data source of the job (report view)."""
    merged = _new_totals(None, "")

    def merge(target, source):
        for key, value in source.items():
            if key in ("data_source_id", "data_source_name"):
                continue
            if isinstance(value, dict):
                target.setdefault(key, {})
                merge(target[key], value)
            elif key == "rss_max":
                if value is not None and (target.get(key) is None or value > target[key]):
                    target[key] = value
            elif key == "physical_cores":
                target[key] = max(target.get(key) or 0, value or 0)
            elif isinstance(value, _NUMBER_TYPES):
                target[key] = (target.get(key) or 0) + value
    for totals in (all_totals or {}).values():
        merge(merged, totals)
    return merged


def _algorithm_view(algorithm):
    """Totals of one pass in the shape the report's speed table expects."""
    ms = float(algorithm.get("ms") or 0.0)
    nbytes = int(algorithm.get("bytes") or 0)
    samples = int(algorithm.get("cpu_samples") or 0)
    return {
        "file_count": int(algorithm.get("files") or 0),
        "includes_evidence": False,
        "bytes": nbytes,
        "elapsed_ms": ms,
        "throughput_mb_s": ((nbytes / 1048576.0) / (ms / 1000.0)) if ms > 0 else 0.0,
        "average_cpu": (algorithm.get("cpu_weighted", 0.0) / samples) if samples else None,
        "cpu_samples": samples,
        "peak_rss": algorithm.get("rss_max"),
        "batch_files": int(algorithm.get("batch_files") or 0),
    }


def _run_summaries(stats, readable_counter):
    """Per-data-source run results for the trials CSV and the report.

    Computed from the running totals (every file) and the evidence-source row.
    ``readable_counter(data_source_id)`` returns the number of readable files
    of that data source in the case database (Eq. 14 denominator).
    """
    rows = stats.get("rows", [])
    code = _normalize_configuration(stats.get("configuration"))
    blake3_run = CONFIGURATIONS[code]["algorithm"] == "BLAKE3"
    all_totals = stats.get("totals", {}) or {}
    evidence_by_source = {}
    for row in rows:
        if row.get("source_kind") == "Evidence source":
            evidence_by_source[str(row.get("data_source_id"))] = row
    keys = list(all_totals.keys())
    for key in evidence_by_source:
        if key not in keys:
            keys.append(key)
    summaries = []
    for key in keys:
        evidence = evidence_by_source.get(key, {})
        totals = all_totals.get(key) or _new_totals(evidence.get("data_source_id"), "")
        source_id = totals.get("data_source_id")
        if source_id is None:
            source_id = evidence.get("data_source_id")
        digest = _algorithm_view(totals["digest"])
        readable = None
        try:
            readable = readable_counter(source_id) if source_id is not None else None
        except _CATCHABLE:
            readable = None
        evidence_cpu, _evidence_samples = _run_cpu_mean([evidence]) if evidence else (None, 0)
        evidence_ok = evidence.get("status") == "ok"
        unreadable = totals["unreadable"] + (
            1 if str(evidence.get("error", "")).startswith(UNREADABLE_PREFIXES) else 0)
        summary = {
            "data_source_id": source_id,
            "data_source": (totals.get("data_source_name") or evidence.get("data_source_name")
                            or evidence.get("name") or str(source_id)),
            "data_source_size_bytes": evidence.get("size_bytes", ""),
            "configuration": code,
            "configuration_label": CONFIGURATIONS[code]["label"],
            "trial_block": stats.get("trial_block", 0),
            "ingest_threads": stats.get("ingest_threads", ""),
            "verification_passes": bool(stats.get("verification_passes")),
            "files_hashed": digest["file_count"],
            "files_error": totals["error"],
            "files_skipped": totals["skipped"],
            "readable_files": readable if readable is not None else "",
            "completeness_percent": (100.0 * digest["file_count"] / readable) if readable else "",
            "digest_agreement_percent": (
                100.0 * totals["matching"] / totals["verified"]
                if (blake3_run and totals["verified"]) else ""),
            "bytes_hashed": digest["bytes"],
            "file_hashing_ms": round(digest["elapsed_ms"], 3),
            "file_engine_ms": round(totals["digest"].get("engine_ms", 0.0), 3),
            "throughput_mib_s": (round(digest["throughput_mb_s"], 3)
                                 if digest["elapsed_ms"] > 0 else ""),
            "cpu_mean_percent": (round(digest["average_cpu"], 3)
                                 if digest["average_cpu"] is not None else ""),
            "cpu_samples": digest["cpu_samples"],
            "peak_rss_mib": digest["peak_rss"] if digest["peak_rss"] is not None else "",
            "evidence_status": evidence.get("status", "not run"),
            "evidence_ms": evidence.get("end_to_end_elapsed_ms", "") if evidence_ok else "",
            "evidence_throughput_mib_s": evidence.get("throughput_mb_s", "") if evidence_ok else "",
            "evidence_cpu_percent": round(evidence_cpu, 3) if evidence_cpu is not None else "",
            "evidence_peak_rss_mib": evidence.get("peak_rss_mb", ""),
            "physical_cores": max(totals["physical_cores"],
                                  int(_number(evidence.get("physical_cores")) or 0)) or "",
            "module_version": MODULE_VERSION,
            "engine_sha256": stats.get("engine_sha256", ""),
            "buffer_tiers": _buffer_tiers_csv_value(),
            "engine_restarts": stats.get("engine_restarts", 0),
            "batch_fallbacks": stats.get("batch_fallbacks", 0),
            "unreadable_items": unreadable,
            "verified_files": totals["algorithms"]["baseline_blake3"]["files"],
            "artifacts_posted": stats.get("artifacts_posted", 0) if POST_ARTIFACTS else "off",
        }
        for prefix in ("baseline_blake3", "md5", "sha256"):
            view = _algorithm_view(totals["algorithms"][prefix])
            summary[prefix + "_ms"] = round(view["elapsed_ms"], 3) if view["file_count"] else ""
            summary[prefix + "_mib_s"] = (round(view["throughput_mb_s"], 3)
                                          if view["elapsed_ms"] > 0 else "")
            summary["evidence_" + prefix + "_ms"] = (
                evidence.get(prefix + "_elapsed_ms", "")
                if evidence.get(prefix + "_status") == "ok" else "")
        summaries.append(summary)
    return summaries


def _csv_value(value):
    if value is None:
        return ""
    try:
        if isinstance(value, unicode):  # noqa: F821 (Jython 2.7)
            return value.encode("utf-8")
    except NameError:
        pass
    return str(value)


def _trials_csv_path():
    if TRIALS_CSV:
        return TRIALS_CSV
    try:
        home = str(System.getProperty("user.home"))
    except _CATCHABLE:
        home = os.path.expanduser("~")
    return os.path.join(home, "BLAKE3_Trials", "autopsy_trials.csv")


def _append_trial_rows(summaries, path=None):
    """Append one CSV row per summary; returns the file written."""
    path = path or _trials_csv_path()
    folder = os.path.dirname(path)
    if folder and not os.path.isdir(folder):
        os.makedirs(folder)
    header = ",".join(AUTOPSY_TRIAL_COLUMNS)
    if os.path.isfile(path) and os.path.getsize(path) > 0:
        handle = open(path, "r")
        try:
            existing = handle.readline().strip()
        finally:
            handle.close()
        if existing.lstrip("\xef\xbb\xbf") != header:
            # Columns changed between module versions: start a new file.
            stem, extension = os.path.splitext(path)
            path = stem + "_v" + MODULE_VERSION.replace(".", "_") + extension
    new_file = not os.path.isfile(path) or os.path.getsize(path) == 0
    handle = open(path, "ab")
    try:
        writer = csv.writer(handle)
        if new_file:
            writer.writerow(list(AUTOPSY_TRIAL_COLUMNS))
        stamp = datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
        for summary in summaries:
            values = dict(summary)
            values.setdefault("timestamp_utc", stamp)
            values.setdefault("case", "")
            writer.writerow([_csv_value(values.get(column, "")) for column in AUTOPSY_TRIAL_COLUMNS])
    finally:
        handle.close()
    return path


def _readable_file_count(data_source_id):
    """Files of the data source in the case database that the module can hash:
    everything except directories and unallocated/unused space blocks."""
    where = (
        "data_source_obj_id = %d AND (meta_type IS NULL OR meta_type != %d) "
        "AND type NOT IN (%d, %d)" % (
            int(data_source_id),
            TskData.TSK_FS_META_TYPE_ENUM.TSK_FS_META_TYPE_DIR.getValue(),
            TskData.TSK_DB_FILES_TYPE_ENUM.UNALLOC_BLOCKS.getFileType(),
            TskData.TSK_DB_FILES_TYPE_ENUM.UNUSED_BLOCKS.getFileType(),
        )
    )
    return int(Case.getCurrentCase().getSleuthkitCase().countFilesWhere(where))

_JOBS = {}
_JOBS_LOCK = threading.RLock()
_REPORT_LISTENERS = {}


class _EvidenceGate(object):
    """Keeps the whole-disk passes and this job's own file hashing apart.

    Autopsy runs the data source module at the same time as the file ingest
    threads. The evaluated whole-disk pass ran first, while the file module was
    busiest (C4 threading uses every core), and the verification passes ran
    later, when file hashing had eased off, so the evaluated pass alone paid
    for the contention. Now every evidence pass (warm-up, evaluated pass and
    verification passes) runs while no file group of the job is being hashed,
    and no file group starts while they run. File groups still run in parallel
    with each other, so per-file hashing is unchanged.
    """

    def __init__(self):
        self._condition = threading.Condition(threading.Lock())
        self._groups = 0
        self._evidence = False
        self._evidence_waiting = 0

    def begin_group(self):
        self._condition.acquire()
        try:
            while self._evidence or self._evidence_waiting:
                self._condition.wait(1.0)
            self._groups += 1
        finally:
            self._condition.release()

    def end_group(self):
        self._condition.acquire()
        try:
            self._groups = max(0, self._groups - 1)
            self._condition.notifyAll()
        finally:
            self._condition.release()

    def begin_evidence(self, max_wait_s=None, cancelled=None):
        """Wait until no file group runs (at most ``max_wait_s``); True if none did.

        New file groups wait from the moment this is called, so only groups
        already running are waited for. After ``max_wait_s`` (or when the job is
        cancelled) the evidence passes start anyway, so a very large file inside
        the image cannot hold them back; the result then records the overlap.
        """
        deadline = None if max_wait_s is None else time.time() + max_wait_s
        self._condition.acquire()
        try:
            self._evidence_waiting += 1
            try:
                while self._evidence or self._groups:
                    if self._groups and not self._evidence and (
                            (deadline is not None and time.time() >= deadline)
                            or (cancelled is not None and cancelled())):
                        break
                    self._condition.wait(1.0)
                alone = not self._groups
            finally:
                self._evidence_waiting -= 1
            self._evidence = True
            return alone
        finally:
            self._condition.release()

    def end_evidence(self):
        self._condition.acquire()
        try:
            self._evidence = False
            self._condition.notifyAll()
        finally:
            self._condition.release()


# One gate per ingest job (kept out of the job stats, which are written as JSON).
_EVIDENCE_GATES = {}
# Longest wait, in seconds, for file groups already running before the
# whole-disk passes start anyway (BLAKE3_EVIDENCE_GATE_WAIT).
EVIDENCE_GATE_MAX_WAIT_S = _environment_integer("BLAKE3_EVIDENCE_GATE_WAIT", 120, minimum=0)
_PASS_NAMES = {"baseline_blake3": "Standard BLAKE3", "md5": "MD5", "sha256": "SHA-256"}


def _evidence_gate(job_id):
    with _JOBS_LOCK:
        gate = _EVIDENCE_GATES.get(job_id)
        if gate is None:
            gate = _EVIDENCE_GATES[job_id] = _EvidenceGate()
        return gate


def _direct_image_path(data_source):
    """Path of a raw single-file image the engine can read directly, else None.

    Only when the data source is one raw image file whose size equals the data
    source size, so the file's bytes are exactly the bytes Autopsy reads.
    """
    if not DIRECT_EVIDENCE_READ:
        return None
    try:
        paths = list(data_source.getPaths())
        if len(paths) != 1:
            return None
        path = paths[0]
        if os.path.splitext(path)[1].lower() not in RAW_IMAGE_EXTENSIONS:
            return None
        if not os.path.isfile(path):
            return None
        if int(os.path.getsize(path)) != int(data_source.getSize()):
            return None
        return path
    except _CATCHABLE:
        return None


def _new_job(job_id):
    return {
        "job_id": job_id,
        "active_instances": 0,
        "listener_registered": False,
        "report_written": False,
        "pending_artifacts": [],
        "finalizing_sources": [],
        "finalized_sources": [],
        "artifacts_posted": 0,
        "artifact_errors": [],
        "rows": [],
        "rows_omitted": 0,
        "hashed": 0,
        "skipped": 0,
        "errors": 0,
        "bytes": 0,
        "elapsed_ms": 0.0,
        "engine_sha256": "",
        "engine_path": "",
        "self_test": "NOT RUN",
        "module_build": MODULE_BUILD,
        "comparison_samples": {"integrity": {}, "performance": {}},
        "started_utc": datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def _job(job_id):
    with _JOBS_LOCK:
        if job_id not in _JOBS:
            _JOBS[job_id] = _new_job(job_id)
        return _JOBS[job_id]


def _instance_started(job_id):
    with _JOBS_LOCK:
        _job(job_id)["active_instances"] += 1


def _is_problem_row(row):
    return bool(
        row.get("status") == "error"
        or str(row.get("error", "") or "").startswith(UNREADABLE_PREFIXES)
        or (row.get("baseline_blake3_status") == "ok"
            and row.get("baseline_blake3_matches") is False))


# Full per-file list CSV spools by job id: path, handle, writer, count.
_FILE_LISTS = {}


def _file_list_append(job_id, row):
    """Write one row to the job's file list CSV; caller holds _JOBS_LOCK."""
    if not FILE_LIST_CSV:
        return
    spool = _FILE_LISTS.get(job_id)
    if spool is None:
        path = os.path.join(_spool_directory(), "blake3_file_list_job%s_%d.csv" % (
            job_id, int(time.time() * 1000)))
        handle = open(path, "wb")
        writer = csv.writer(handle)
        writer.writerow(list(FILE_LIST_COLUMNS))
        spool = {"path": path, "handle": handle, "writer": writer, "count": 0}
        _FILE_LISTS[job_id] = spool
    spool["writer"].writerow([_csv_value(row.get(column, "")) for column in FILE_LIST_COLUMNS])
    spool["count"] += 1


def _finish_file_list(job_id, report_dir, stem):
    """Close the file list and move it next to the report; returns its path."""
    with _JOBS_LOCK:
        spool = _FILE_LISTS.pop(job_id, None)
        if spool is None:
            return ""
        try:
            spool["handle"].close()
        except _CATCHABLE:
            pass
    target = os.path.join(report_dir, stem + "_files.csv")
    try:
        shutil.move(spool["path"], target)
        return target
    except _CATCHABLE:
        return spool["path"]


def _record(job_id, row):
    message = None
    with _JOBS_LOCK:
        stats = _job(job_id)
        if row.get("status") == "ok":
            stats["hashed"] += 1
            stats["bytes"] += int(row.get("size_bytes", 0))
            stats["elapsed_ms"] += float(row.get("end_to_end_elapsed_ms", 0.0))
        elif row.get("status") == "skipped":
            stats["skipped"] += 1
        else:
            stats["errors"] += 1
        row.setdefault("trial_block", stats.get("trial_block", ""))
        try:
            _file_list_append(job_id, row)
        except _CATCHABLE as exc:
            stats.setdefault("file_list_errors", []).append(str(exc))
        if row.get("source_kind") == "File":
            _add_to_totals(stats, row)
            kept = stats.setdefault("rows_kept", {"sample": 0, "problem": 0})
            if _is_problem_row(row):
                keep = kept["problem"] < REPORT_PROBLEM_ROWS
                if keep:
                    kept["problem"] += 1
            elif row.get("status") == "ok":
                keep = kept["sample"] < REPORT_SAMPLE_ROWS
                if keep:
                    kept["sample"] += 1
            else:
                # Folder entries and other items with no content to hash: in
                # the totals and the file list CSV, not in the HTML table.
                keep = False
        else:
            # The evidence-source result is always kept, whatever the limit.
            keep = True
        if keep:
            stats["rows"].append(row)
        else:
            stats["rows_omitted"] += 1
        now = time.time()
        last = stats.setdefault("last_progress_post", now)
        if PROGRESS_INTERVAL_S and now - last >= PROGRESS_INTERVAL_S:
            stats["last_progress_post"] = now
            message = (
                "BLAKE3 still working: %d hashed, %d skipped, %d errors so far "
                "(%s of file data hashed). Verification passes run after each group "
                "of up to %d files per ingest thread." % (
                    stats["hashed"], stats["skipped"], stats["errors"],
                    _format_bytes(stats["bytes"]), PENDING_CHUNK_FILES))
    if message:
        try:
            IngestServices.getInstance().postMessage(IngestMessage.createMessage(
                IngestMessage.MessageType.INFO, MODULE_NAME, message))
        except _CATCHABLE:
            pass


def _claim_comparison_sample(job_id, category, size_bytes):
    """Select integrity coverage separately from performance-eligible files."""
    if COMPARE_EVERY_FILE:
        return True, int(size_bytes) >= PERFORMANCE_MIN_BYTES
    category = str(category or "Other")
    with _JOBS_LOCK:
        samples = _job(job_id)["comparison_samples"]
        integrity_counts = samples["integrity"]
        performance_counts = samples["performance"]
        integrity_count = int(integrity_counts.get(category, 0))
        performance_count = int(performance_counts.get(category, 0))
        integrity_sample = integrity_count < INTEGRITY_SAMPLE_LIMIT
        performance_sample = (
            int(size_bytes) >= PERFORMANCE_MIN_BYTES
            and performance_count < COMPARISON_SAMPLE_LIMIT
        )
        if integrity_sample:
            integrity_counts[category] = integrity_count + 1
        if performance_sample:
            performance_counts[category] = performance_count + 1
        return integrity_sample, performance_sample


def _instance_finished(job_id):
    should_report = False
    with _JOBS_LOCK:
        stats = _job(job_id)
        stats["active_instances"] = max(0, stats["active_instances"] - 1)
        # Normal data-source ingest is finalized by the Autopsy
        # DATA_SOURCE_ANALYSIS_COMPLETED listener below. This shutdown path is
        # only a fallback for file-only ingest jobs where no data-source module
        # was created.
        if (
            stats["active_instances"] == 0
            and not stats["listener_registered"]
            and not stats["report_written"]
        ):
            stats["report_written"] = True
            should_report = True
    if should_report:
        # No safe completion event was registered. Keep results in the report,
        # but never fall back to database writes from an ingest worker.
        _generate_report(job_id)


class _BLAKE3ReportListener(PropertyChangeListener):
    """Finalize artifacts and report after the matching analysis finishes."""

    def __init__(self, job_id, data_source_id):
        self.job_id = job_id
        self.data_source_id = data_source_id

    def propertyChange(self, event):
        try:
            property_name = str(event.getPropertyName())
            data_source_completed = str(
                IngestManager.IngestJobEvent.DATA_SOURCE_ANALYSIS_COMPLETED.toString()
            )
            job_completed = str(IngestManager.IngestJobEvent.COMPLETED.toString())
            if property_name not in (data_source_completed, job_completed):
                return
            if property_name == data_source_completed:
                try:
                    event_source = event.getDataSource()
                    if (
                        event.getIngestJobId() != self.job_id
                        or event_source.getId() != self.data_source_id
                    ):
                        return
                except _CATCHABLE:
                    return
                # This event also represents cancellation. Import may still
                # be running in that case, so artifact writes are unsafe.
                if str(event.getResult()) != "ANALYSIS_COMPLETED":
                    return
            else:
                # COMPLETED uses oldValue for the top-level ingest job ID.
                if event.getOldValue() != self.job_id:
                    return
            with _JOBS_LOCK:
                stats = _job(self.job_id)
                if self.data_source_id in stats["finalizing_sources"]:
                    return
                stats["finalizing_sources"].append(self.data_source_id)
            # Keep Autopsy's event publisher free to deliver the blackboard
            # notifications generated by artifact posting.
            worker = threading.Thread(target=self._finalize)
            worker.daemon = True
            worker.start()
        except _CATCHABLE as exc:
            try:
                IngestServices.getInstance().postMessage(
                    IngestMessage.createMessage(
                        IngestMessage.MessageType.ERROR,
                        MODULE_NAME,
                        "BLAKE3 report completion listener failed: " + str(exc),
                    )
                )
            except _CATCHABLE:
                pass

    def _finalize(self):
        try:
            # Let the live poster finish its current batch, so the final flush
            # below posts only what is left and the report counts every artifact.
            _stop_live_posting(self.job_id, self.data_source_id)
            _flush_artifacts(self.job_id, self.data_source_id)
            with _JOBS_LOCK:
                stats = _job(self.job_id)
                stats["finalized_sources"].append(self.data_source_id)
                should_report = (
                    not stats["report_written"]
                    and not stats["pending_artifacts"]
                    and stats["active_instances"] == 0
                    and len(stats["finalized_sources"]) == len(stats["finalizing_sources"])
                )
                if should_report:
                    stats["report_written"] = True
            if should_report:
                _generate_report(self.job_id)
        finally:
            try:
                IngestManager.getInstance().removeIngestJobEventListener(self)
            except _CATCHABLE:
                pass
            with _JOBS_LOCK:
                _REPORT_LISTENERS.pop((self.job_id, self.data_source_id), None)


def _register_report_listener(job_id, data_source):
    key = (job_id, data_source.getId())
    with _JOBS_LOCK:
        if key in _REPORT_LISTENERS:
            return
        listener = _BLAKE3ReportListener(job_id, data_source.getId())
        IngestManager.getInstance().addIngestJobEventListener(listener)
        _REPORT_LISTENERS[key] = listener
        _job(job_id)["listener_registered"] = True


def _adaptive_buffer(size_bytes):
    """Mirror the sidecar's adaptive_chunk_size with a smooth \u22644\u00d7 ramp.

    Adjacent tiers differ by at most 4\u00d7, eliminating the previous 8\u00d7 jump at
    the old 16 MiB boundary.  Values are kept in sync with the sidecar via the
    shared BLAKE3_SMALL_FILE_LIMIT and BLAKE3_BUFFER_TIERS environment variables.
    """
    if size_bytes < 512 * 1024:
        return BUFFER_TIERS[0]
    if size_bytes < 4 * 1024 * 1024:
        return BUFFER_TIERS[1]
    if size_bytes < _SMALL_FILE_LIMIT:
        return BUFFER_TIERS[2]
    if size_bytes < 128 * 1024 * 1024:
        return BUFFER_TIERS[3]
    if size_bytes < 1024 * 1024 * 1024:
        return BUFFER_TIERS[4]
    return BUFFER_TIERS[5]


def _valid_digest(value, expected_length=64):
    if value is None or len(str(value)) != int(expected_length):
        return False
    try:
        int(str(value), 16)
        return True
    except _CATCHABLE:
        return False


def _sha256_file(path):
    digest = MessageDigest.getInstance("SHA-256")
    stream = FileInputStream(path)
    buffer = zeros(1024 * 1024, 'b')
    try:
        while True:
            count = stream.read(buffer)
            if count < 0:
                break
            if count:
                digest.update(buffer, 0, count)
    finally:
        stream.close()
    return "".join(["%02x" % (byte_value & 0xFF) for byte_value in digest.digest()])


def _engine_path():
    module_dir = os.path.dirname(os.path.abspath(__file__))
    configured = os.environ.get("BLAKE3_ENGINE_PATH", "").strip()
    candidates = [
        configured,
        os.path.join(module_dir, "optimized_blake3_hasher.exe"),
    ]
    for candidate in candidates:
        if candidate and os.path.isfile(candidate):
            return candidate
    raise IngestModule.IngestModuleException(
        "optimized_blake3_hasher.exe was not found next to blake3_ingest_module.py"
    )


class _Sidecar(object):
    """One engine process and its persistent data stream.

    Recovery rules (no call blocks forever, and one bad file never stops the
    ingest job):

    * read error or short read from Autopsy: the rest of the declared size (up
      to PAD_LIMIT_BYTES) is sent as zeros, so the engine finishes the request
      and the stream stays in step; that digest is discarded and the input is
      reported as unreadable;
    * any failure that leaves the stream out of step (write error, cancel, a
      remainder too large to pad, no or invalid answer): the engine is
      restarted and re-validated; results of a half-sent request are never
      awaited;
    * a batch that fails this way is re-sent one file at a time;
    * a watchdog kills an engine that makes no progress for STALL_TIMEOUT_S
      seconds, which unblocks the waiting call;
    * after MAX_RESTART_FAILURES failed restarts in a row the engine is marked
      unavailable and every later request fails at once.
    """

    def __init__(self, path):
        self.path = path
        self.process = None
        self.output = None
        self.input = None
        self.restart_count = 0
        self.recovered_reads = 0
        self.batch_fallbacks = 0
        self.last_batch_recovered = False
        self.dead = False
        self._restart_failures = 0
        # Transfer buffers by size, allocated once per engine connection.
        self._buffers = {}
        # Read-ahead buffers by size (READ_AHEAD_DEPTH each), allocated once.
        self._ahead_buffers = {}
        self._zero = None
        self._busy = False
        self._stalled = False
        self._closed = False
        self._last_activity = time.time()
        # Seconds without progress before the watchdog restarts the engine
        # (raised for a direct read, see hash_path).
        self._stall_limit = STALL_TIMEOUT_S
        # Ingest context watched while a direct read runs, so a cancelled job
        # stops the engine instead of waiting for the whole image.
        self._cancel_context = None
        # True when the engine can read the evidence source itself (path_read_test).
        self.direct_read = False
        self._start()
        watchdog = threading.Thread(target=self._watch, name="blake3-engine-watchdog")
        watchdog.setDaemon(True)
        watchdog.start()

    # ── process management ──────────────────────────────────────────────────

    def _buffer(self, size):
        size = max(1, int(size))
        buffer = self._buffers.get(size)
        if buffer is None:
            buffer = zeros(size, 'b')
            self._buffers[size] = buffer
        return buffer

    def _touch(self):
        self._last_activity = time.time()

    def _watch(self):
        """Kill an engine that makes no progress, so a blocked call returns."""
        while not self._closed:
            time.sleep(2.0)
            try:
                if self._busy and time.time() - self._last_activity > self._stall_limit:
                    self._stalled = True
                    self._kill_tree(self.process)
                    self._touch()
                elif (self._busy and self._cancel_context is not None
                      and _is_cancelled(self._cancel_context)):
                    self._cancel_context = None
                    self._kill_tree(self.process)
                    self._touch()
            except _CATCHABLE:
                pass

    def _kill_tree(self, process):
        """Kill the engine and every process it started.

        optimized_blake3_hasher.exe is a PyInstaller one-file build: the process
        Java starts is a launcher that runs the real engine as a child process,
        and the child inherits the data stream. Killing only the launcher leaves
        the child holding the pipes, so a blocked readLine() never returns and the
        orphaned engine keeps running. The descendants are listed (Java 9+
        ProcessHandle) before the launcher dies, because afterwards they are no
        longer its descendants.
        """
        if process is None:
            return
        children = []
        try:
            children = list(process.descendants().toArray())
        except _CATCHABLE:
            children = []
        for child in children:
            try:
                child.destroyForcibly()
            except _CATCHABLE:
                pass
        try:
            kill = getattr(process, "destroyForcibly", None)
            if kill is not None:
                kill()
            else:
                process.destroy()
        except _CATCHABLE:
            pass

    def _start(self):
        command = [self.path, "--server"]
        # Test switch: cap the engine's native threads for this ingest job.
        if STREAM_THREADS:
            command += ["--threads", str(STREAM_THREADS)]
        builder = ProcessBuilder(command)
        # Nothing reads the engine's stderr and a Windows pipe holds only a few
        # KiB, so send it to a log file instead (ProcessBuilder.Redirect, Java 7+).
        try:
            log_path = os.path.join(str(System.getProperty("java.io.tmpdir")),
                                    "blake3_engine_stderr.log")
            builder.redirectError(ProcessBuilder.Redirect.appendTo(JFile(log_path)))
        except _CATCHABLE:
            builder.redirectErrorStream(False)
        self.process = builder.start()
        self.output = self.process.getOutputStream()
        self.input = BufferedReader(InputStreamReader(self.process.getInputStream()))
        self._stalled = False
        self._touch()

    def _stop(self):
        """Kill the engine first, then close the streams.

        Closing the output first could block on a full pipe when the engine is
        no longer reading; once the process is gone every close returns at once.
        """
        process, self.process = self.process, None
        output, self.output = self.output, None
        reader, self.input = self.input, None
        self._kill_tree(process)
        for stream in (output, reader):
            if stream is not None:
                try:
                    stream.close()
                except _CATCHABLE:
                    pass

    def alive(self):
        try:
            return self.process is not None and self.process.isAlive()
        except _CATCHABLE:
            return False

    def _restart_and_validate(self):
        """Start a fresh engine and check it against the empty-input vector."""
        self._stop()
        if self.dead:
            raise IOError("engine unavailable")
        try:
            self._start()
            self.restart_count += 1
            count, result, error = self.hash_content(
                _EmptyContent(), 0, profile="blake3_optimized", _recover=False)
            digest = str(result.get("digest", "")).lower() if result else ""
            if (error or result is None or result.get("status") != "ok"
                    or digest != KNOWN_EMPTY):
                raise IOError(error or "restart self-test failed")
        except _CATCHABLE:
            self._stop()
            self._restart_failures += 1
            if self._restart_failures >= MAX_RESTART_FAILURES:
                self.dead = True
            raise
        self._restart_failures = 0

    def _ready(self, recover):
        """None when the engine can take a request, else the reason it cannot."""
        if self.dead:
            return ("ENGINE_UNAVAILABLE (%d restarts in a row failed)"
                    % MAX_RESTART_FAILURES)
        if self.alive() and self.output is not None and self.input is not None:
            return None
        if not recover:
            return "ENGINE_NOT_RUNNING"
        try:
            self._restart_and_validate()
            return None
        except _CATCHABLE as exc:
            return "ENGINE_RESTART_FAILED: " + str(exc)

    def _failed_request(self, offset, message, recover):
        """The stream is out of step: restart (or stop) the engine, never wait."""
        detail = str(message)
        if self._stalled:
            detail += "; ENGINE_STALLED (no progress for %d s)" % STALL_TIMEOUT_S
            self._stalled = False
        if recover:
            try:
                self._restart_and_validate()
                detail += "; ENGINE_RESTARTED_AND_SELF_TESTED"
            except _CATCHABLE as exc:
                detail += "; ENGINE_RESTART_FAILED: " + str(exc)
        else:
            self._stop()
        return offset, None, detail

    # ── stream primitives (raise _PipeError on any stream failure) ───────────

    def _write(self, data, start=None, count=None):
        try:
            if start is None:
                self.output.write(data)
            else:
                self.output.write(data, start, count)
        except _CATCHABLE as exc:
            raise _PipeError(str(exc))
        self._touch()

    def _flush(self):
        try:
            self.output.flush()
        except _CATCHABLE as exc:
            raise _PipeError(str(exc))
        self._touch()

    def _read_line(self):
        try:
            line = self.input.readLine()
        except _CATCHABLE as exc:
            raise _PipeError(str(exc))
        self._touch()
        return line

    def _pad(self, remaining):
        """Send zeros so the engine receives the full declared size."""
        if self._zero is None:
            self._zero = zeros(FIXED_TRANSFER_BYTES, 'b')
        while remaining > 0:
            count = min(remaining, len(self._zero))
            self._write(self._zero, 0, count)
            remaining -= count

    def _send_body(self, content, size_bytes, chunk_size, context, progress, read_ahead):
        """Send exactly size_bytes, or raise _ReadFailure, _Cancelled or _PipeError."""
        if read_ahead:
            return self._send_read_ahead(content, size_bytes, chunk_size, context, progress)
        buffer = self._buffer(chunk_size)
        offset = 0
        while offset < size_bytes:
            if _is_cancelled(context):
                raise _Cancelled(offset)
            requested = min(chunk_size, size_bytes - offset)
            try:
                count = content.read(buffer, offset, requested)
            except _CATCHABLE as exc:
                raise _ReadFailure(
                    offset, "AUTOPSY_READ_ERROR at byte %d: %s" % (offset, exc))
            if count <= 0:
                raise _ReadFailure(
                    offset, "SHORT_READ (%d of %d bytes)" % (offset, size_bytes))
            self._write(buffer, 0, count)
            offset += count
            if progress is not None:
                progress(offset, size_bytes)
        return offset

    def _send_read_ahead(self, content, size_bytes, chunk_size, context, progress):
        """Write chunks to the engine while a helper thread reads the next ones.

        Chunks are written strictly in order, so the bytes the engine sees (and
        the digest) are identical to the sequential path.
        """
        buffers = self._ahead_buffers.get(chunk_size)
        if buffers is None:
            buffers = [zeros(chunk_size, 'b') for _ in range(READ_AHEAD_DEPTH)]
            self._ahead_buffers[chunk_size] = buffers
        free = Queue.Queue()
        full = Queue.Queue()
        for buffer in buffers:
            free.put(buffer)
        stop = threading.Event()

        def reader():
            offset = 0
            try:
                while offset < size_bytes and not stop.isSet():
                    buffer = free.get()
                    if buffer is None:
                        return
                    count = content.read(buffer, offset, min(chunk_size, size_bytes - offset))
                    if count <= 0:
                        break
                    full.put(("data", buffer, count))
                    offset += count
                full.put(("end", None, 0))
            except _CATCHABLE as exc:
                full.put(("error", str(exc), 0))

        worker = threading.Thread(target=reader, name="blake3-read-ahead")
        worker.setDaemon(True)
        worker.start()
        sent = 0
        try:
            while True:
                try:
                    kind, item, count = full.get(True, 1.0)
                except Queue.Empty:
                    if time.time() - self._last_activity > STALL_TIMEOUT_S:
                        raise _ReadFailure(
                            sent, "AUTOPSY_READ_TIMEOUT (no data for %d s)" % STALL_TIMEOUT_S)
                    continue
                if kind == "end":
                    break
                if kind == "error":
                    raise _ReadFailure(
                        sent, "AUTOPSY_READ_ERROR at byte %d: %s" % (sent, item))
                if _is_cancelled(context):
                    raise _Cancelled(sent)
                self._write(item, 0, count)
                sent += count
                free.put(item)
                if progress is not None:
                    progress(sent, size_bytes)
        finally:
            stop.set()
            free.put(None)
            worker.join(5.0)
            if worker.isAlive():
                # The reader is still inside content.read(); never hand its
                # buffers to the next request.
                self._ahead_buffers.pop(chunk_size, None)
        if sent < size_bytes:
            raise _ReadFailure(sent, "SHORT_READ (%d of %d bytes)" % (sent, size_bytes))
        return sent

    # ── requests ─────────────────────────────────────────────────────────────

    def hash_content(
            self,
            content,
            size_bytes,
            context=None,
            progress=None,
            profile="blake3_optimized",
            _recover=True,
            adaptive_transfer=True):
        """Hash one input in one request; returns (bytes_sent, result, error).

        Never blocks forever and never leaves the data stream out of step.
        """
        size_bytes = int(size_bytes)
        problem = self._ready(_recover)
        if problem:
            return 0, None, problem
        chunk_size = _transfer_buffer(size_bytes, adaptive_transfer)
        header = JString(json.dumps({"size": size_bytes, "profile": str(profile)})
                         + "\n").getBytes("US-ASCII")
        offset = 0
        read_error = None
        line = None
        self._busy = True
        self._touch()
        try:
            try:
                self._write(header)
                try:
                    offset = self._send_body(
                        content, size_bytes, chunk_size, context, progress,
                        _uses_read_ahead(size_bytes, adaptive_transfer))
                except _ReadFailure as failure:
                    offset = failure.offset
                    read_error = failure.detail
                    remaining = size_bytes - offset
                    if remaining > PAD_LIMIT_BYTES:
                        return self._failed_request(offset, read_error, _recover)
                    # Keep the stream in step; this digest is discarded below.
                    self._pad(remaining)
                    self.recovered_reads += 1
                self._flush()
                line = self._read_line()
            except _Cancelled as cancelled:
                return self._failed_request(cancelled.offset, "CANCELLED", _recover)
            except _PipeError as exc:
                return self._failed_request(
                    offset, read_error or ("ENGINE_STREAM_IO_ERROR: " + str(exc)), _recover)
            except _CATCHABLE as exc:
                # Anything unexpected after the header was written leaves the
                # stream out of step: restart the engine rather than continue.
                return self._failed_request(offset, "UNEXPECTED_ERROR: " + str(exc), _recover)
        finally:
            self._busy = False
        if not line:
            return self._failed_request(offset, read_error or "NO_ENGINE_RESPONSE", _recover)
        if read_error:
            return offset, None, read_error
        try:
            return offset, json.loads(str(line)), None
        except _CATCHABLE:
            return self._failed_request(offset, "INVALID_ENGINE_RESPONSE", _recover)

    def hash_batch(self, items, context=None, _recover=True, adaptive_transfer=True):
        """Hash several files in one request; returns one (bytes, result, error) per item.

        An unreadable file is completed with zeros so the batch still finishes
        (its digest is discarded). If the stream breaks, the engine is restarted
        and the remaining files are hashed one at a time; results of a
        half-sent batch are never awaited.
        """
        self.last_batch_recovered = False
        if not items:
            return []
        problem = self._ready(_recover)
        if problem:
            return [(0, None, problem) for _item in items]
        count = len(items)
        header = JString(json.dumps({
            "batch": count,
            "requests": [{"size": int(size), "profile": str(profile)}
                         for (_content, size, profile) in items],
        }) + "\n").getBytes("US-ASCII")
        offsets = [0] * count
        read_errors = [None] * count
        received = {}
        failure = None
        self._busy = True
        self._touch()
        try:
            try:
                self._write(header)
                for index in range(count):
                    content, size_bytes, _profile = items[index]
                    size_bytes = int(size_bytes)
                    try:
                        offsets[index] = self._send_body(
                            content, size_bytes,
                            _transfer_buffer(size_bytes, adaptive_transfer),
                            context, None, False)
                    except _ReadFailure as exc:
                        offsets[index] = exc.offset
                        read_errors[index] = exc.detail
                        remaining = size_bytes - exc.offset
                        if remaining > PAD_LIMIT_BYTES:
                            raise _PipeError("could not resynchronize after " + exc.detail)
                        self._pad(remaining)
                        self.recovered_reads += 1
                self._flush()
                for index in range(count):
                    line = self._read_line()
                    if not line:
                        raise _PipeError("NO_ENGINE_RESPONSE")
                    try:
                        received[index] = json.loads(str(line))
                    except _CATCHABLE:
                        raise _PipeError("INVALID_ENGINE_RESPONSE")
            except _Cancelled:
                failure = "CANCELLED"
            except _PipeError as exc:
                failure = "ENGINE_STREAM_IO_ERROR: " + str(exc)
            except _CATCHABLE as exc:
                failure = "UNEXPECTED_ERROR: " + str(exc)
        finally:
            self._busy = False

        if failure is None:
            results = []
            for index in range(count):
                if read_errors[index]:
                    results.append((offsets[index], None, read_errors[index]))
                else:
                    results.append((offsets[index], received[index], None))
            return results

        # The stream is out of step: restart the engine, then hash whatever has
        # no result yet one file at a time.
        _offset, _none, detail = self._failed_request(0, failure, _recover)
        self.last_batch_recovered = True
        resend = _recover and failure != "CANCELLED"
        if resend:
            self.batch_fallbacks += 1
        results = []
        for index in range(count):
            content, size_bytes, profile = items[index]
            if index in received:
                results.append((offsets[index], received[index], None))
            elif read_errors[index]:
                results.append((offsets[index], None, read_errors[index]))
            elif not resend or self.dead:
                results.append((offsets[index], None, detail))
            else:
                results.append(self.hash_content(
                    content, size_bytes, context=context, profile=profile,
                    adaptive_transfer=adaptive_transfer))
        return results

    def hash_path(self, path, size_bytes, profile="blake3_optimized", context=None,
                  _recover=True, warm=False):
        """Ask the engine to hash the file at ``path`` itself; returns (bytes, result, error).

        The request carries no body ("size": 0), so an engine built before
        direct reads simply hashes zero bytes and the stream stays in step.
        """
        size_bytes = int(size_bytes)
        problem = self._ready(_recover)
        if problem:
            return 0, None, problem
        request = {"size": 0, "profile": str(profile), "path": path,
                   "expected_size": size_bytes}
        if warm:
            request["warm"] = True
        header = JString(json.dumps(request) + "\n").getBytes("US-ASCII")
        line = None
        self._busy = True
        self._stall_limit = STALL_TIMEOUT_S + int(size_bytes // DIRECT_READ_MIN_RATE)
        self._cancel_context = context
        self._touch()
        try:
            try:
                self._write(header)
                self._flush()
                line = self._read_line()
            except _PipeError as exc:
                return self._failed_request(
                    0, "CANCELLED" if _is_cancelled(context)
                    else "ENGINE_STREAM_IO_ERROR: " + str(exc), _recover)
            except _CATCHABLE as exc:
                return self._failed_request(0, "UNEXPECTED_ERROR: " + str(exc), _recover)
        finally:
            self._busy = False
            self._stall_limit = STALL_TIMEOUT_S
            self._cancel_context = None
        if not line:
            return self._failed_request(
                0, "CANCELLED" if _is_cancelled(context) else "NO_ENGINE_RESPONSE", _recover)
        try:
            result = json.loads(str(line))
        except _CATCHABLE:
            return self._failed_request(0, "INVALID_ENGINE_RESPONSE", _recover)
        try:
            actual = int(result.get("bytes_read", 0) or 0)
        except _CATCHABLE:
            actual = 0
        return actual, result, None

    def path_read_test(self):
        """Check that the engine can hash a file by path (engines built before can't)."""
        probe = os.path.join(_spool_directory(), "blake3_direct_read_probe_%d.bin"
                             % int(time.time() * 1000))
        try:
            handle = open(probe, "wb")
            try:
                handle.write("abc")
            finally:
                handle.close()
            count, result, error = self.hash_path(probe, 3, "blake3_optimized")
        except _CATCHABLE as exc:
            return False, "probe failed: " + str(exc)
        finally:
            try:
                os.remove(probe)
            except _CATCHABLE:
                pass
        digest = str(result.get("digest", "")).lower() if result else ""
        if not error and result is not None and result.get("status") == "ok" and digest == KNOWN_ABC:
            return True, "the engine reads raw disk images directly"
        if digest == KNOWN_EMPTY:
            return False, ("the engine was built before direct reads were added; rebuild "
                           "optimized_blake3_hasher.exe with build_sidecar.ps1")
        return False, "probe failed: %s" % (
            error or (result.get("message") if result else "no result") or "unexpected digest")

    # ── startup probes ──────────────────────────────────────────────────────

    def self_test(self):
        count, result, error = self.hash_content(_EmptyContent(), 0)
        if error or result is None:
            return False, error or "no result"
        digest = str(result.get("digest", "")).lower()
        if result.get("status") != "ok" or digest != KNOWN_EMPTY:
            return False, "empty-input published vector mismatch"
        return True, "published empty-input vector passed"

    def batch_self_test(self):
        """Verify the engine speaks the batch protocol before evidence is sent."""
        try:
            results = self.hash_batch(
                [(_EmptyContent(), 0, "blake3_optimized")],
                context=None,
                _recover=False,
            )
        except _CATCHABLE as exc:
            return False, "batch protocol probe raised an exception: " + str(exc)
        if len(results) != 1:
            return False, (
                "batch protocol probe returned %d result line(s) for 1 "
                "request; the sidecar does not speak the batch protocol"
                % len(results)
            )
        actual, result, error = results[0]
        digest = str(result.get("digest", "")).lower() if result else ""
        if error or result is None or result.get("status") != "ok" or digest != KNOWN_EMPTY:
            return False, (
                "batch protocol probe failed (%s); the sidecar was likely "
                "built before batching was added to optimized_blake3.py"
                % (error or (result.get("message") if result else "no result"))
            )
        try:
            self._restart_and_validate()
        except _CATCHABLE as exc:
            return False, "sidecar restart after batch probe failed: " + str(exc)
        return True, "batch protocol probe passed"

    def profiles_self_test(self, profiles):
        """Hash an empty input with every engine profile the job will use."""
        checked = []
        for profile in profiles:
            if profile in checked:
                continue
            count, result, error = self.hash_content(
                _EmptyContent(), 0, profile=profile, _recover=False)
            expected = EMPTY_DIGESTS.get(profile, KNOWN_EMPTY)
            digest = str(result.get("digest", "")).lower() if result else ""
            if error or result is None or result.get("status") != "ok" or digest != expected:
                return False, "profile %s: %s" % (
                    profile, error or (result.get("message") if result else "no result")
                    or "empty-input digest mismatch")
            checked.append(profile)
        return True, "engine profiles verified: " + ", ".join(checked)

    def close(self):
        self._closed = True
        self._stop()
        self._buffers = {}
        self._ahead_buffers = {}

class _EmptyContent(object):
    def read(self, buffer, offset, requested):
        return -1


def _baseline_hashes(file_obj):
    result = {"md5": "", "sha256": ""}
    methods = {
        "md5": "getMd5Hash",
        "sha256": "getSha256Hash",
    }
    for name, method_name in methods.items():
        try:
            value = getattr(file_obj, method_name)()
            if value:
                result[name] = str(value)
        except _CATCHABLE:
            pass
    return result


def _attach_autopsy_hash_checks(row, file_obj):
    """Record digest agreement with hashes already stored by Autopsy."""
    autopsy_hashes = _baseline_hashes(file_obj)
    for name in ("md5", "sha256"):
        autopsy_digest = str(autopsy_hashes.get(name, "") or "").lower()
        measured_digest = str(row.get(name, "") or "").lower()
        row["autopsy_" + name] = autopsy_digest
        row[name + "_matches_autopsy"] = (
            measured_digest == autopsy_digest
            if measured_digest and autopsy_digest else None
        )


def _refresh_autopsy_hash_checks(rows):
    """Refresh stored-hash comparisons when the completion report is built."""
    try:
        sleuthkit_case = Case.getCurrentCase().getSleuthkitCase()
    except _CATCHABLE:
        return
    for row in rows:
        if row.get("source_kind") != "File" or not row.get("object_id"):
            continue
        try:
            file_obj = sleuthkit_case.getAbstractFileById(int(row["object_id"]))
            if file_obj is not None:
                _attach_autopsy_hash_checks(row, file_obj)
        except _CATCHABLE:
            pass


def _category(name):
    raw_name = str(name or "")
    basename = os.path.basename(raw_name)
    # Strip common Autopsy-appended suffixes (slack space copies, ADS
    # streams) so the underlying artifact name can still be recognized.
    metadata_stem = basename.split("-slack", 1)[0].split(":", 1)[0].strip()
    extension = os.path.splitext(raw_name)[1].lower()

    # NTFS / exFAT / FAT filesystem metadata and other synthetic
    # filesystem-internal objects (e.g. $MFT, $Bitmap, $UpCase,
    # $ALLOC_BITMAP, and their slack-space copies) carry no conventional
    # extension and would otherwise all collapse into "Other". Recognizing
    # them by name keeps that bucket meaningful.
    filesystem_metadata_names = (
        "$MFT", "$MFTMIRR", "$LOGFILE", "$VOLUME", "$ATTRDEF", "$BITMAP",
        "$BOOT", "$BADCLUS", "$SECURE", "$UPCASE", "$UPCASE_TABLE",
        "$EXTEND", "$QUOTA", "$OBJID", "$REPARSE", "$USNJRNL", "$TXF_DATA",
        "$ALLOC_BITMAP", "$UNALLOC", "$ROOT", "$FAT1", "$FAT2",
        "$ORPHANFILES", "$DIRECTORY", "$I30",
    )
    if metadata_stem.startswith("$") or metadata_stem.upper() in filesystem_metadata_names:
        return "Filesystem Metadata"

    # OS paging/hibernation files: not user documents, and worth their own
    # bucket rather than falling into "Other" or "System & Logs" noise.
    if basename.lower() in ("pagefile.sys", "hiberfil.sys", "swapfile.sys"):
        return "OS Paging & Hibernation"

    categories = [
        ("Documents", (
            ".pdf", ".docx", ".doc", ".rtf", ".odt", ".txt", ".md",
            ".xls", ".xlsx", ".ods", ".csv", ".tsv",
            ".ppt", ".pptx", ".odp", ".pages", ".numbers",
        )),
        ("Images", (
            ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff",
            ".webp", ".heic", ".heif", ".svg", ".ico", ".raw", ".cr2",
            ".nef", ".arw", ".psd",
        )),
        ("Audio", (
            ".mp3", ".wav", ".flac", ".aac", ".ogg", ".wma", ".m4a",
            ".aiff", ".opus", ".mid", ".midi",
        )),
        ("Video", (
            ".mp4", ".avi", ".mkv", ".mov", ".wmv", ".flv", ".webm",
            ".m4v", ".mpg", ".mpeg", ".3gp", ".ts",
        )),
        ("Archives", (
            ".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2",
            ".xz", ".cab", ".ace", ".arj", ".z",
        )),
        ("Executables & Installers", (
            ".exe", ".elf", ".dll", ".so", ".dylib", ".bin", ".msi",
            ".bat", ".cmd", ".sh", ".app", ".apk", ".ipa", ".jar",
            ".com", ".scr",
        )),
        ("Disk & Forensic Images", (
            ".dd", ".e01", ".ex01", ".l01", ".lx01", ".vmdk", ".vhd",
            ".vhdx", ".img", ".iso", ".ad1", ".aff", ".raw",
        )),
        ("Databases", (
            ".db", ".sqlite", ".sqlite3", ".sqlitedb", ".mdb", ".accdb",
            ".dbf",
        )),
        ("Email & Messaging", (
            ".pst", ".ost", ".eml", ".msg", ".mbox", ".edb",
        )),
        ("Web, Code & Scripts", (
            ".html", ".htm", ".xml", ".json", ".js", ".css", ".py",
            ".java", ".c", ".cpp", ".h", ".php", ".rb", ".ps1",
        )),
        ("System & Logs", (
            ".log", ".ini", ".cfg", ".conf", ".reg", ".plist", ".sys",
            ".dat", ".evtx", ".evt",
        )),
        ("Fonts", (
            ".ttf", ".otf", ".woff", ".woff2",
        )),
        ("Certificates & Keys", (
            ".pem", ".crt", ".cer", ".pfx", ".p12", ".key",
        )),
    ]
    for label, extensions in categories:
        if extension in extensions:
            return label
    return "Other"


def _get_artifact_type(blackboard):
    try:
        # New type name so the "Optimized BLAKE3" display name also applies in
        # a case that already has the older V4 type (Autopsy keeps the first
        # display name it saw for a type name).
        return blackboard.getOrAddArtifactType(
            "BLAKE3_HASH_RESULT_V6", "Optimized BLAKE3"
        )
    except _CATCHABLE:
        return blackboard.getArtifactType("BLAKE3_HASH_RESULT_V6")


def _attribute(blackboard, name, display, value):
    try:
        attribute_type = blackboard.getOrAddAttributeType(
            name,
            BlackboardAttribute.TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.STRING,
            display,
        )
    except _CATCHABLE:
        attribute_type = blackboard.getAttributeType(name)
    return BlackboardAttribute(attribute_type, MODULE_NAME, str(value))


# Result-table columns, in display order. New attribute type names (V6) so the
# column headings below are used even in a case that already holds the older
# BLAKE3_V4 / V5 attribute types (Autopsy keeps the first display name it saw).
ARTIFACT_FIELDS = (
    ("BLAKE3_V6_DIGEST", "BLAKE3 Hash Digest"),
    ("BLAKE3_V6_SIZE", "File Size"),
    ("BLAKE3_V6_TIME", "Time"),
    ("BLAKE3_V6_THROUGHPUT", "Throughput"),
    ("BLAKE3_V6_CPU", "CPU"),
    ("BLAKE3_V6_PEAK_MEMORY", "Peak Memory"),
    ("BLAKE3_V6_SIMD", "SIMD Dispatch"),
    ("BLAKE3_V6_THREADS", "Threads"),
    ("BLAKE3_V6_CATEGORY", "Evidence Category"),
    ("BLAKE3_V6_DATA_SOURCE", "Data Source"),
)


# Instruction sets reported in the SIMD Dispatch column, highest first. Each
# entry: (normalized token searched for, text displayed).
_SIMD_INSTRUCTION_SETS = (
    ("avx512", "avx-512"),
    ("avx2", "avx2"),
    ("sse41", "sse4.1"),
    ("sse2", "sse2"),
    ("neon", "neon"),
)


def _simd_instruction_set(value):
    """Only the instruction set from the engine's SIMD report, e.g. "avx2"."""
    text = str(value or "").lower()
    for character in ("-", "_", ".", " "):
        text = text.replace(character, "")
    for token, label in _SIMD_INSTRUCTION_SETS:
        if token in text:
            return label
    return "N/A"


def _artifact_values(row):
    """The attribute values of one BLAKE3 artifact, in ARTIFACT_FIELDS order."""
    cpu_value = row.get("cpu_utilization_percent", "N/A")
    rss_value = row.get("peak_rss_mb", "N/A")
    return [
        str(row.get("digest", "")),
        _format_bytes(row.get("size_bytes", 0)),
        _format_ms(row.get("end_to_end_elapsed_ms", "")),
        _format_rate(row.get("throughput_mb_s", "")),
        _format_percent(cpu_value) if str(cpu_value) not in ("N/A", "", "None") else "N/A",
        _format_mib(rss_value) if str(rss_value) not in ("N/A", "", "None") else "N/A",
        _simd_instruction_set(row.get("simd_tier", "")),
        str(row.get("threads_used", "")),
        str(row.get("category", "Other")),
        str(row.get("data_source_name", "") or "N/A"),
    ]


def _post_artifact(blackboard, content, values):
    artifact_type = _get_artifact_type(blackboard)
    attributes = ArrayList()
    for (name, display), value in zip(ARTIFACT_FIELDS, values):
        attributes.add(_attribute(blackboard, name, display, value))
    artifact = content.newArtifact(artifact_type.getTypeID())
    artifact.addAttributes(attributes)
    blackboard.postArtifact(artifact, MODULE_NAME)


# Artifact spool files by (job_id, data_source_id): open handle and path.
# A 512 GB image can hold millions of files; keeping a file object and a result
# row per file in memory until the analysis completes exhausted the Java heap.
# File artifacts therefore wait on disk as one line each (object id + the
# twelve attribute values) and the file is looked up again by id when posting.
_ARTIFACT_SPOOLS = {}


def _spool_directory():
    try:
        folder = str(Case.getCurrentCase().getTempDirectory())
        if folder:
            if not os.path.isdir(folder):
                os.makedirs(folder)
            return folder
    except _CATCHABLE:
        pass
    return str(System.getProperty("java.io.tmpdir"))


def _spool_append(job_id, data_source_id, object_id, values):
    """Append one artifact line; caller holds _JOBS_LOCK."""
    key = (job_id, data_source_id)
    spool = _ARTIFACT_SPOOLS.get(key)
    if spool is None:
        path = os.path.join(_spool_directory(), "blake3_artifacts_job%s_ds%s_%d.jsonl" % (
            job_id, data_source_id, int(time.time() * 1000)))
        spool = {"path": path, "handle": open(path, "w"), "count": 0}
        _ARTIFACT_SPOOLS[key] = spool
    spool["handle"].write(json.dumps([int(object_id), values]) + "\n")
    spool["count"] += 1


def _queue_artifact(job_id, data_source_id, blackboard, content, row):
    """Retain results without acquiring any Autopsy database write locks.

    In Autopsy 4.22.1, newArtifact during streaming image import can deadlock
    the case write lock against the has-children cache lock. Only the matching
    analysis-completed listener may drain this queue. File artifacts go to an
    on-disk spool (bounded memory); the evidence-source artifact, one per data
    source, stays in memory with its content object.
    """
    if not POST_ARTIFACTS:
        with _JOBS_LOCK:
            stats = _job(job_id)
            stats["artifacts_not_posted"] = stats.get("artifacts_not_posted", 0) + 1
        return
    values = _artifact_values(row)
    object_id = row.get("object_id")
    with _JOBS_LOCK:
        stats = _job(job_id)
        if row.get("source_kind") == "File" and object_id is not None:
            try:
                _spool_append(job_id, data_source_id, object_id, values)
                stats["spooled_artifacts"] = stats.get("spooled_artifacts", 0) + 1
                return
            except _CATCHABLE as exc:
                stats.setdefault("spool_errors", []).append(str(exc))
        stats["pending_artifacts"].append((data_source_id, content, values))


def _audit_stats(stats):
    """Exclude runtime Java handles from the JSON audit representation."""
    audit = dict(stats)
    audit["pending_artifact_count"] = len(audit.pop("pending_artifacts", []))
    return audit


def _flush_artifacts(job_id, data_source_id):
    """Publish after analysis, outside both ingest workers and _JOBS_LOCK."""
    with _JOBS_LOCK:
        stats = _job(job_id)
        pending = [item for item in stats["pending_artifacts"]
                   if item[0] == data_source_id]
        stats["pending_artifacts"] = [item for item in stats["pending_artifacts"]
                                      if item[0] != data_source_id]
        spool = _ARTIFACT_SPOOLS.pop((job_id, data_source_id), None)
        if spool is not None:
            try:
                spool["handle"].close()
            except _CATCHABLE:
                pass
    sleuthkit_case = Case.getCurrentCase().getSleuthkitCase()
    blackboard = sleuthkit_case.getBlackboard()

    def post(content, values, object_id):
        try:
            _post_artifact(blackboard, content, values)
            with _JOBS_LOCK:
                stats["artifacts_posted"] += 1
        except _CATCHABLE as exc:
            with _JOBS_LOCK:
                stats["artifact_errors"].append({"object_id": object_id, "error": str(exc)})

    for unused_source_id, content, values in pending:
        try:
            object_id = content.getId()
        except _CATCHABLE:
            object_id = None
        post(content, values, object_id)
    if spool is not None:
        handle = open(spool["path"], "r")
        try:
            for line in handle:
                if not line.strip():
                    continue
                object_id = None
                try:
                    object_id, values = json.loads(line)
                    content = sleuthkit_case.getAbstractFileById(int(object_id))
                    if content is None:
                        raise IOError("file id %s not found in the case database" % object_id)
                except _CATCHABLE as exc:
                    with _JOBS_LOCK:
                        stats["artifact_errors"].append(
                            {"object_id": object_id, "error": str(exc)})
                    continue
                post(content, values, object_id)
        finally:
            handle.close()
        try:
            os.remove(spool["path"])
        except _CATCHABLE:
            pass
    if stats["artifact_errors"]:
        IngestServices.getInstance().postMessage(IngestMessage.createMessage(
            IngestMessage.MessageType.WARNING,
            MODULE_NAME,
            "%d BLAKE3 case artifact(s) could not be published. "
            "Hash results are retained in the report audit data."
            % len(stats["artifact_errors"]),
        ))


# ── Live posting to "Optimized BLAKE3" during ingest ────────────────────────
# Hashed files are shown under Data Artifacts while the job runs. Posting starts
# when the data source ingest module begins processing: in a streaming ingest
# that happens only after Autopsy has finished adding the data source, so the
# write-lock deadlock of 4.22.1 during image import (see _queue_artifact) is
# avoided. Before that, results wait in the spool as before. Every few seconds a
# background thread takes the spooled results (and the evidence-source result
# once it is ready) and posts them; the final flush posts whatever is left.
_LIVE_POSTERS = {}


def _start_live_posting(job_id, data_source_id, context):
    if not POST_ARTIFACTS or LIVE_POST_INTERVAL_S <= 0:
        return
    key = (job_id, data_source_id)
    with _JOBS_LOCK:
        if key in _LIVE_POSTERS:
            return
        stop = threading.Event()
        thread = threading.Thread(
            target=_live_post_loop, args=(job_id, data_source_id, context, stop),
            name="blake3-live-artifacts")
        thread.setDaemon(True)
        _LIVE_POSTERS[key] = {"stop": stop, "thread": thread}
        _job(job_id)["live_artifact_posting"] = True
    thread.start()


def _stop_live_posting(job_id, data_source_id):
    """Stop the live poster and wait until its current batch is posted."""
    with _JOBS_LOCK:
        poster = _LIVE_POSTERS.pop((job_id, data_source_id), None)
    if poster is None:
        return
    poster["stop"].set()
    try:
        poster["thread"].join()
    except _CATCHABLE:
        pass


def _live_post_loop(job_id, data_source_id, context, stop):
    while not stop.isSet():
        stop.wait(LIVE_POST_INTERVAL_S)
        if stop.isSet():
            break
        if _is_cancelled(context):
            # A cancelled job posts nothing more, as at the end of the job.
            break
        try:
            _post_live_batch(job_id, data_source_id)
        except _CATCHABLE as exc:
            with _JOBS_LOCK:
                _job(job_id).setdefault("live_post_errors", []).append(str(exc))


def _post_live_batch(job_id, data_source_id):
    """Post the results queued since the last batch; the spool restarts empty."""
    sleuthkit_case = Case.getCurrentCase().getSleuthkitCase()
    blackboard = sleuthkit_case.getBlackboard()
    with _JOBS_LOCK:
        stats = _job(job_id)
        pending = [item for item in stats["pending_artifacts"] if item[0] == data_source_id]
        stats["pending_artifacts"] = [item for item in stats["pending_artifacts"]
                                      if item[0] != data_source_id]
        spool = _ARTIFACT_SPOOLS.pop((job_id, data_source_id), None)
        if spool is not None:
            try:
                spool["handle"].close()
            except _CATCHABLE:
                pass
    if not pending and spool is None:
        return

    def post(content, values, object_id):
        try:
            _post_artifact(blackboard, content, values)
            with _JOBS_LOCK:
                stats["artifacts_posted"] += 1
                stats["live_artifacts_posted"] = stats.get("live_artifacts_posted", 0) + 1
        except _CATCHABLE as exc:
            with _JOBS_LOCK:
                stats["artifact_errors"].append({"object_id": object_id, "error": str(exc)})

    for unused_source_id, content, values in pending:
        try:
            object_id = content.getId()
        except _CATCHABLE:
            object_id = None
        post(content, values, object_id)
    if spool is None:
        return
    handle = open(spool["path"], "r")
    try:
        for line in handle:
            if not line.strip():
                continue
            object_id = None
            try:
                object_id, values = json.loads(line)
                content = sleuthkit_case.getAbstractFileById(int(object_id))
                if content is None:
                    raise IOError("file id %s not found in the case database" % object_id)
            except _CATCHABLE as exc:
                with _JOBS_LOCK:
                    stats["artifact_errors"].append({"object_id": object_id, "error": str(exc)})
                continue
            post(content, values, object_id)
    finally:
        handle.close()
    try:
        os.remove(spool["path"])
    except _CATCHABLE:
        pass


def _safe_name(content):
    try:
        return str(content.getName())
    except _CATCHABLE:
        return "unknown"


def _hash_one(
        sidecar,
        content,
        size_bytes,
        context,
        source_kind,
        progress=None,
        profile="blake3_optimized",
        adaptive_transfer=True,
        image_path=None):
    warmed_by_engine = False
    if image_path:
        # Untimed: the engine reads the image into the file cache first, so every
        # algorithm's timed pass starts with the image in memory when it fits.
        warm_count, warm_result, warm_error = sidecar.hash_path(
            image_path, size_bytes, profile=profile, context=context, warm=True)
        warmed_by_engine = bool(not warm_error and warm_result
                                and warm_result.get("status") == "ok")
    started_ns = System.nanoTime()
    if image_path:
        # The engine reads the raw image file itself (_direct_image_path).
        actual, result, bridge_error = sidecar.hash_path(
            image_path, size_bytes, profile=profile, context=context)
    else:
        actual, result, bridge_error = sidecar.hash_content(
            content,
            size_bytes,
            context=context,
            progress=progress,
            profile=profile,
            adaptive_transfer=adaptive_transfer,
        )
    elapsed_ms = max(0.0, (System.nanoTime() - started_ns) / 1000000.0)
    name = _safe_name(content)
    base = {
        "name": name,
        "source_kind": source_kind,
        "category": _category(name),
        "size_bytes": int(size_bytes),
        "bytes_read": int(actual),
        "end_to_end_elapsed_ms": round(elapsed_ms, 3),
        "throughput_mb_s": round(
            (float(size_bytes) / (1024.0 * 1024.0)) / (elapsed_ms / 1000.0), 3
        ) if elapsed_ms > 0.0 else 0.0,
        "transfer_buffer": _transfer_buffer(size_bytes, adaptive_transfer),
        "read_ahead": _uses_read_ahead(size_bytes, adaptive_transfer),
    }
    if image_path:
        base["engine_cache_warmup"] = warmed_by_engine
    try:
        base["object_id"] = int(content.getId())
    except _CATCHABLE:
        pass
    if bridge_error:
        if str(bridge_error).startswith(UNREADABLE_PREFIXES):
            base.update({
                "status": "skipped",
                "error": bridge_error,
                "reason": (
                    "Autopsy could not read the content (read error, or fewer bytes "
                    "than the declared content size); no digest was accepted"
                ),
                "digest": "",
            })
        else:
            base.update({"status": "error", "error": bridge_error, "digest": ""})
        return base
    if result is None or result.get("status") != "ok":
        base.update({
            "status": "error",
            "error": str(result.get("message", "engine error")) if result else "engine error",
            "digest": "",
        })
        return base
    digest = str(result.get("digest", ""))
    if (
        actual != int(size_bytes)
        or not _valid_digest(digest, DIGEST_LENGTHS.get(profile, 64))
    ):
        base.update({"status": "error", "error": "byte-count/digest validation failed", "digest": ""})
        return base
    base.update(_engine_fields(result, profile))
    base.update({"status": "ok", "error": "", "digest": digest.lower()})
    return base


def _engine_fields(result, profile):
    """Metrics reported by the engine for one request (Table 9)."""
    return {
        "engine_elapsed_ms": result.get(
            "elapsed_ms", float(result.get("elapsed_s", 0.0)) * 1000.0
        ),
        "engine_throughput_mb_s": result.get("throughput_mb_s", ""),
        "cpu_utilization_percent": result.get("cpu_utilization_percent", "N/A"),
        "cpu_samples": result.get("cpu_samples", ""),
        "process_cpu_percent": result.get("process_cpu_percent", "N/A"),
        "peak_rss_mb": result.get("peak_rss_mb", "N/A"),
        "simd_tier": result.get("simd_tier", "native runtime dispatch"),
        "threads_used": result.get("threads_used", ""),
        "io_strategy": result.get("io_strategy", "Autopsy streamed IPC"),
        "chunk_size": result.get("chunk_size", ""),
        "backend": result.get("backend", "packaged native engine"),
        "backend_version": result.get("backend_version", ""),
        "algorithm": result.get("algorithm", "BLAKE3"),
        "profile": result.get("profile", profile),
        "physical_cores": result.get("physical_cores", ""),
    }


def _verification_pass(sidecar, content, size_bytes, context, prefix, profile, progress=None,
                       image_path=None):
    """One independent verification request (fixed 1 MiB transfer, no batching)."""
    row = _hash_one(
        sidecar,
        content,
        size_bytes,
        context,
        "Verification",
        progress=progress,
        profile=profile,
        adaptive_transfer=False,
        image_path=image_path,
    )
    return {
        prefix + "_status": row.get("status", "error"),
        prefix + "_error": row.get("error", ""),
        prefix + "_digest": row.get("digest", ""),
        prefix + "_elapsed_ms": row.get("end_to_end_elapsed_ms", ""),
        prefix + "_throughput_mb_s": row.get("throughput_mb_s", ""),
        prefix + "_cpu_utilization_percent": row.get("cpu_utilization_percent", "N/A"),
        prefix + "_cpu_samples": row.get("cpu_samples", ""),
        prefix + "_peak_rss_mb": row.get("peak_rss_mb", "N/A"),
        prefix + "_bytes_read": row.get("bytes_read", 0),
        prefix + "_backend": row.get("backend", ""),
        prefix + "_profile": row.get("profile", profile),
    }


def _comparison_hashes(
        sidecar,
        content,
        size_bytes,
        context,
        progress_factory=None,
        image_path=None):
    """Baseline BLAKE3, MD5 and SHA-256 verification passes for one object."""
    comparisons = {}
    for index, (prefix, profile) in enumerate(VERIFICATION_PROFILES):
        progress = (progress_factory(index, len(VERIFICATION_PROFILES))
                    if progress_factory else None)
        comparisons.update(_verification_pass(
            sidecar, content, size_bytes, context, prefix, profile, progress,
            image_path=image_path))
        if comparisons.get(prefix + "_error") == "CANCELLED":
            break
    return comparisons


def _apply_verification(row, code):
    """Compare the evaluated digest with the verification passes (Eq. 13 input).

    BLAKE3 configurations (C0-C4) must equal the independent baseline BLAKE3
    digest. R1/R2 must equal their own algorithm's verification pass; their
    digests are not compared with BLAKE3.
    """
    row["md5"] = row.get("md5_digest", "")
    row["sha256"] = row.get("sha256_digest", "")
    primary = str(row.get("digest", "")).lower()
    algorithm = CONFIGURATIONS[code]["algorithm"]
    if algorithm == "BLAKE3":
        baseline = str(row.get("baseline_blake3_digest", "")).lower()
        row["baseline_blake3_matches"] = bool(baseline and primary and baseline == primary)
        if (
            row.get("status") == "ok"
            and row.get("baseline_blake3_status") == "ok"
            and not row["baseline_blake3_matches"]
        ):
            row["status"] = "error"
            row["error"] = "BASELINE_BLAKE3_DIGEST_MISMATCH"
    else:
        prefix = "md5" if algorithm == "MD5" else "sha256"
        reference = str(row.get(prefix + "_digest", "")).lower()
        row["baseline_blake3_matches"] = None
        row["primary_matches_verification"] = bool(reference and primary and reference == primary)
        if (
            row.get("status") == "ok"
            and row.get(prefix + "_status") == "ok"
            and not row["primary_matches_verification"]
        ):
            row["status"] = "error"
            row["error"] = "%s_VERIFICATION_DIGEST_MISMATCH" % algorithm.replace("-", "")
    return row


def _record_for(module, row):
    """Record a row tagged with the module's data source and configuration."""
    row["data_source_id"] = getattr(module, "data_source_id", None)
    row["data_source_name"] = getattr(module, "data_source_name", "")
    row.setdefault("configuration", getattr(module, "code", DEFAULT_CONFIGURATION))
    _record(module.job_id, row)


class BLAKE3SettingsPanel(IngestModuleIngestJobSettingsPanel):
    """Ingest job settings: configuration (Table 8), trial block, verification passes."""

    def __init__(self, settings):
        self.local_settings = settings
        self.initComponents()
        self.customizeComponents()

    def initComponents(self):
        self.setLayout(BoxLayout(self, BoxLayout.Y_AXIS))
        self.add(JLabel("Configuration (thesis Table 8):"))
        labels = Vector()
        for code in CONFIGURATION_ORDER:
            labels.add(CONFIGURATIONS[code]["label"])
        self.configuration_box = JComboBox(labels)
        self.add(self.configuration_box)
        self.add(JLabel(" "))
        self.add(JLabel("Trial block (1-30 for measured trials; 0 = not a trial):"))
        self.trial_spinner = JSpinner(SpinnerNumberModel(0, 0, 9999, 1))
        self.add(self.trial_spinner)
        self.add(JLabel(" "))
        self.verification_box = JCheckBox(
            "After hashing, run the verification passes (baseline BLAKE3, MD5, SHA-256)")
        self.add(self.verification_box)

    def customizeComponents(self):
        values = _job_settings(self.local_settings)
        self.configuration_box.setSelectedIndex(
            list(CONFIGURATION_ORDER).index(values["configuration"]))
        self.trial_spinner.setValue(values["trial_block"])
        self.verification_box.setSelected(bool(values["verification_passes"]))

    def getSettings(self):
        code = CONFIGURATION_ORDER[max(0, self.configuration_box.getSelectedIndex())]
        self.local_settings.setSetting(SETTING_CONFIGURATION, code)
        self.local_settings.setSetting(SETTING_TRIAL_BLOCK, str(int(self.trial_spinner.getValue())))
        self.local_settings.setSetting(
            SETTING_VERIFICATION, "true" if self.verification_box.isSelected() else "false")
        return self.local_settings


class BLAKE3IngestModuleFactory(IngestModuleFactoryAdapter):
    def getModuleDisplayName(self):
        return MODULE_NAME

    def getModuleDescription(self):
        return (
            "BLAKE3 hashing of every readable file and the complete evidence source "
            "under a selectable configuration (C0-C4, R1 MD5, R2 SHA-256; thesis "
            "Table 8), with exact byte-count validation, optional baseline "
            "BLAKE3/MD5/SHA-256 verification passes, and an HTML/JSON report. "
            "Build: " + MODULE_BUILD
        )

    def getModuleVersionNumber(self):
        return MODULE_VERSION

    def getDefaultIngestJobSettings(self):
        settings = GenericIngestModuleJobSettings()
        defaults = _job_settings(None)
        settings.setSetting(SETTING_CONFIGURATION, defaults["configuration"])
        settings.setSetting(SETTING_TRIAL_BLOCK, str(defaults["trial_block"]))
        settings.setSetting(
            SETTING_VERIFICATION, "true" if defaults["verification_passes"] else "false")
        return settings

    def hasIngestJobSettingsPanel(self):
        return True

    def getIngestJobSettingsPanel(self, settings):
        if not isinstance(settings, GenericIngestModuleJobSettings):
            settings = self.getDefaultIngestJobSettings()
        return BLAKE3SettingsPanel(settings)

    def isFileIngestModuleFactory(self):
        return True

    def createFileIngestModule(self, ingestOptions):
        return BLAKE3FileIngestModule(ingestOptions)

    def isDataSourceIngestModuleFactory(self):
        return True

    def createDataSourceIngestModule(self, ingestOptions):
        return BLAKE3DataSourceIngestModule(ingestOptions)


def _ingest_thread_count():
    try:
        from org.sleuthkit.autopsy.core import UserPreferences
        return int(UserPreferences.numberOfFileIngestThreads())
    except _CATCHABLE:
        return ""


def _startup_module(module, context):
    module.context = context
    module.job_id = context.getJobId()
    module.services = IngestServices.getInstance()
    current_case = Case.getCurrentCase()
    module.blackboard = current_case.getSleuthkitCase().getBlackboard()
    module.data_source_id = context.getDataSource().getId()
    try:
        module.data_source_name = str(context.getDataSource().getName())
    except _CATCHABLE:
        module.data_source_name = ""
    job_settings = _job_settings(getattr(module, "settings", None))
    module.code = job_settings["configuration"]
    module.config = CONFIGURATIONS[module.code]
    module.verification = job_settings["verification_passes"]
    # Register before any file is processed, including file-only ingest jobs.
    _register_report_listener(module.job_id, context.getDataSource())
    module.engine_path = _engine_path()
    try:
        module.sidecar = _Sidecar(module.engine_path)
    except _CATCHABLE as exc:
        raise IngestModule.IngestModuleException(
            "Could not start optimized_blake3_hasher.exe (%s). Windows Smart App "
            "Control or antivirus software may be blocking it." % exc)
    passed, message = module.sidecar.self_test()
    if not passed:
        module.sidecar.close()
        raise IngestModule.IngestModuleException(
            "BLAKE3 engine published-vector self-test failed: " + message
        )
    batch_passed, batch_message = module.sidecar.batch_self_test()
    if not batch_passed:
        module.sidecar.close()
        raise IngestModule.IngestModuleException(
            "The BLAKE3 engine does not support the batch protocol used by "
            "this ingest module (" + batch_message + "). Rebuild "
            "optimized_blake3_hasher.exe from the current optimized_blake3.py "
            "with build_sidecar.ps1 and replace it next to "
            "blake3_ingest_module.py, then re-run ingest."
        )
    profiles = [module.config["profile"]]
    if module.verification:
        profiles += [profile for _prefix, profile in VERIFICATION_PROFILES]
    profiles_passed, profiles_message = module.sidecar.profiles_self_test(profiles)
    if not profiles_passed:
        module.sidecar.close()
        raise IngestModule.IngestModuleException(
            "The BLAKE3 engine does not support the profiles required by "
            + module.config["label"] + " (" + profiles_message + "). Rebuild "
            "optimized_blake3_hasher.exe from the current optimized_blake3.py."
        )
    # Restarts during the startup probes are expected; count only later ones.
    module.sidecar.restart_count = 0
    with _JOBS_LOCK:
        stats = _job(module.job_id)
        stats["engine_path"] = module.engine_path
        stats["engine_sha256"] = _sha256_file(module.engine_path)
        stats["self_test"] = "PASSED: " + message
        stats["batch_self_test"] = "PASSED: " + batch_message
        stats["profiles_self_test"] = "PASSED: " + profiles_message
        stats["configuration"] = module.code
        stats["configuration_label"] = module.config["label"]
        stats["engine_profile"] = module.config["profile"]
        stats["trial_block"] = job_settings["trial_block"]
        stats["verification_passes"] = bool(module.verification)
        stats["ingest_threads"] = _ingest_thread_count()
        stats["buffer_tiers"] = list(BUFFER_TIERS)
        stats["read_ahead"] = bool(READ_AHEAD)
        stats["file_cache_warmup"] = bool(FILE_CACHE_WARMUP)
        stats["stream_buffer_cap"] = STREAM_BUFFER_CAP
        stats["stall_timeout_s"] = STALL_TIMEOUT_S
        stats["warmup_max_bytes"] = WARMUP_MAX_BYTES
        stats["evidence_warmup_max_bytes"] = EVIDENCE_WARMUP_MAX_BYTES
        stats["post_artifacts"] = bool(POST_ARTIFACTS)
        stats["report_sample_rows"] = REPORT_SAMPLE_ROWS
        stats["report_problem_rows"] = REPORT_PROBLEM_ROWS
        warn_tiers = bool(BUFFER_TIERS_ERROR) and not stats.get("buffer_tiers_warned")
        stats["buffer_tiers_warned"] = bool(stats.get("buffer_tiers_warned") or warn_tiers)
    if warn_tiers:
        module.services.postMessage(IngestMessage.createMessage(
            IngestMessage.MessageType.WARNING, MODULE_NAME, BUFFER_TIERS_ERROR))
    _instance_started(module.job_id)


def _shutdown_module(module):
    sidecar = getattr(module, "sidecar", None)
    if sidecar is not None:
        if getattr(module, "job_id", None) is not None:
            with _JOBS_LOCK:
                stats = _job(module.job_id)
                stats["engine_restarts"] = stats.get("engine_restarts", 0) + sidecar.restart_count
                stats["recovered_reads"] = stats.get("recovered_reads", 0) + sidecar.recovered_reads
                stats["batch_fallbacks"] = stats.get("batch_fallbacks", 0) + sidecar.batch_fallbacks
                if sidecar.dead:
                    stats["engine_unavailable"] = True
        try:
            sidecar.close()
        except _CATCHABLE:
            pass
    if getattr(module, "job_id", None) is not None:
        _instance_finished(module.job_id)


class BLAKE3FileIngestModule(FileIngestModule):
    def __init__(self, settings=None):
        self.settings = settings
        self.context = None
        self.sidecar = None
        self.job_id = None
        # Per-instance pending-batch queue (each Autopsy ingest thread gets its
        # own module instance, so no cross-thread sharing occurs here).
        self._batch_queue = []
        # Rows waiting for the verification passes that run after hashing.
        self._deferred = []
        # Files queued by process(), hashed and verified in groups of
        # PENDING_CHUNK_FILES (_process_group) so memory stays bounded.
        self._pending_files = []
        self._groups_done = 0

    def startUp(self, context):
        _startup_module(self, context)
        self._batch_queue = []
        self._deferred = []
        self._pending_files = []
        self._groups_done = 0

    def process(self, file_obj):
        try:
            file_type = file_obj.getType()
            skip_reason = None
            if file_obj.isDir():
                skip_reason = (
                    "Directory entry: represents a folder in the filesystem "
                    "tree, not file content, so there are no bytes to hash."
                )
            elif file_type == TskData.TSK_DB_FILES_TYPE_ENUM.UNALLOC_BLOCKS:
                skip_reason = (
                    "Unallocated space block file: a synthetic Autopsy object "
                    "representing free/deleted space on the volume rather "
                    "than a real, recovered file."
                )
            elif file_type == TskData.TSK_DB_FILES_TYPE_ENUM.UNUSED_BLOCKS:
                skip_reason = (
                    "Unused space block file: a synthetic Autopsy object "
                    "representing reserved-but-unused space on the volume "
                    "rather than a real, recovered file."
                )
            if skip_reason is not None:
                _record_for(self, {
                    "status": "skipped",
                    "name": _safe_name(file_obj),
                    "source_kind": "File",
                    "category": _category(_safe_name(file_obj)),
                    "size_bytes": int(file_obj.getSize()),
                    "reason": skip_reason,
                })
                return IngestModule.ProcessResult.OK

            # Queued, then hashed in groups of PENDING_CHUNK_FILES: each group
            # gets its evaluated pass and, straight after, its verification
            # passes, so the passes stay comparable while memory stays bounded.
            self._pending_files.append(file_obj)
            if len(self._pending_files) >= PENDING_CHUNK_FILES:
                self._process_group(final=False)
            elif POST_ARTIFACTS and LIVE_POST_INTERVAL_S > 0:
                # Live display: hash (and verify) files as they arrive instead of
                # holding up to PENDING_CHUNK_FILES, so they appear under
                # "Optimized BLAKE3" during the job. Small files still go to the
                # engine BATCH_WINDOW per request; a partly filled batch carries
                # over to the next file, as in Table 8.
                self._process_group(final=False)

        except _CATCHABLE as exc:
            _record_for(self, {
                "status": "error",
                "name": _safe_name(file_obj),
                "source_kind": "File",
                "category": _category(_safe_name(file_obj)),
                "size_bytes": int(file_obj.getSize()),
                "error": str(exc),
            })
        return IngestModule.ProcessResult.OK

    def _flush_batch(self, pending):
        """Send a group of up to BATCH_WINDOW small files in one request."""
        profile = self.config["profile"]
        adaptive = self.config["adaptive_buffer"]
        items = [
            (f, int(f.getSize()), profile)
            for f in pending
        ]
        warmed = [_warm_content(self.sidecar, f, int(f.getSize())) for f in pending]
        batch_started_ns = System.nanoTime()
        batch_results = self.sidecar.hash_batch(
            items, context=self.context, adaptive_transfer=adaptive)
        batch_elapsed_ms = max(
            0.0, (System.nanoTime() - batch_started_ns) / 1000000.0
        )
        # True when the batch had to be re-sent one file at a time; its timing
        # then includes an engine restart and is not a normal measurement.
        recovered = bool(getattr(self.sidecar, "last_batch_recovered", False))

        # One round trip is measured for the whole batch. It is divided among
        # the batch's files in proportion to their sizes in bytes (Section 3.5),
        # so per-file times are estimates marked BATCH-EST while the batch and
        # job totals remain exact.
        total_actual_bytes = sum(
            max(0, int(batch_item[0])) for batch_item in batch_results
        )

        for file_obj, batch_item in zip(pending, batch_results):
            actual, engine_result, bridge_error = batch_item
            size_bytes = int(file_obj.getSize())
            name = _safe_name(file_obj)

            if total_actual_bytes > 0:
                item_elapsed_ms = batch_elapsed_ms * (
                    max(0, int(actual)) / float(total_actual_bytes)
                )
            elif batch_results:
                item_elapsed_ms = batch_elapsed_ms / float(len(batch_results))
            else:
                item_elapsed_ms = 0.0
            item_throughput = (
                (float(size_bytes) / (1024.0 * 1024.0)) / (item_elapsed_ms / 1000.0)
                if item_elapsed_ms > 0.0 else 0.0
            )

            base = {
                "name": name,
                "source_kind": "File",
                "category": _category(name),
                "size_bytes": size_bytes,
                "bytes_read": int(actual),
                "end_to_end_elapsed_ms": round(item_elapsed_ms, 3),
                "throughput_mb_s": round(item_throughput, 3),
                "transfer_buffer": _transfer_buffer(size_bytes, adaptive),
                "read_ahead": False,
                "batch_mode": True,
                "batch_elapsed_ms": round(batch_elapsed_ms, 3),
                "batch_item_count": len(batch_results),
                "batch_recovered": recovered,
                "cache_control": ("untimed warm-up read" if all(warmed)
                                  else "no warm-up read"),
            }
            try:
                base["object_id"] = int(file_obj.getId())
            except _CATCHABLE:
                pass

            if bridge_error:
                if str(bridge_error).startswith(UNREADABLE_PREFIXES):
                    base.update({
                        "status": "skipped",
                        "error": bridge_error,
                        "reason": (
                            "Autopsy could not read the content (read error, or fewer "
                            "bytes than the declared content size); no digest was accepted"
                        ),
                        "digest": "",
                    })
                else:
                    base.update({"status": "error", "error": bridge_error, "digest": ""})
                _record_for(self, base)
                continue

            if engine_result is None or engine_result.get("status") != "ok":
                base.update({
                    "status": "error",
                    "error": str(engine_result.get("message", "engine error"))
                    if engine_result else "engine error",
                    "digest": "",
                })
                _record_for(self, base)
                continue

            digest = str(engine_result.get("digest", ""))
            if actual != size_bytes or not _valid_digest(digest, DIGEST_LENGTHS.get(profile, 64)):
                base.update({
                    "status": "error",
                    "error": "byte-count/digest validation failed",
                    "digest": "",
                })
                _record_for(self, base)
                continue

            base.update(_engine_fields(engine_result, profile))
            base.update({"status": "ok", "error": "", "digest": digest.lower()})
            self._post_file_row(base, file_obj)

    def _post_file_row(self, row, file_obj):
        """Defer a hashed file to the verification passes, or record it now."""
        row["configuration"] = self.code
        if row["status"] == "ok" and self.verification:
            integrity_sample, performance_sample = _claim_comparison_sample(
                self.job_id,
                row.get("category", "Other"),
                row.get("size_bytes", 0),
            )
            row["comparison_integrity_sample"] = bool(integrity_sample)
            row["comparison_performance_sample"] = bool(performance_sample)
            row["comparison_scope"] = (
                "all-files" if COMPARE_EVERY_FILE else (
                    "integrity+performance" if integrity_sample and performance_sample else (
                        "performance" if performance_sample else (
                            "integrity" if integrity_sample else "optimized-only"
                        )
                    )
                )
            )
            if integrity_sample or performance_sample:
                self._deferred.append((row, file_obj))
                return
        elif row["status"] == "ok":
            row["comparison_scope"] = "verification passes disabled"
        self._finish_file_row(row, file_obj)

    def _finish_file_row(self, row, file_obj):
        if row.get("digest"):
            _attach_autopsy_hash_checks(row, file_obj)
        _record_for(self, row)
        if row["status"] == "ok":
            # Artifacts are BLAKE3 results; R1/R2 reference runs post none.
            if self.config["algorithm"] == "BLAKE3" and (
                POST_ALL_FILE_ARTIFACTS or row.get("comparison_scope") != "optimized-only"
            ):
                row["configuration_label"] = self.config["label"]
                _queue_artifact(
                    self.job_id, self.data_source_id, self.blackboard, file_obj, row
                )
        elif row["status"] == "error":
            self.services.postMessage(IngestMessage.createMessage(
                IngestMessage.MessageType.ERROR,
                MODULE_NAME,
                "BLAKE3 failed for %s: %s" % (row["name"], row.get("error", "")),
            ))

    def _run_verification_passes(self):
        """Separate full passes after hashing: baseline BLAKE3, then MD5, then SHA-256."""
        try:
            for prefix, profile in VERIFICATION_PROFILES:
                for row, file_obj in self._deferred:
                    try:
                        if self.context is not None and self.context.isJobCancelled():
                            row.setdefault("verification_note", "verification cancelled")
                            continue
                    except _CATCHABLE:
                        pass
                    row.update(_verification_pass(
                        self.sidecar, file_obj, int(file_obj.getSize()),
                        self.context, prefix, profile))
            for row, _file_obj in self._deferred:
                _apply_verification(row, self.code)
        except _CATCHABLE as exc:
            for row, _file_obj in self._deferred:
                row.setdefault("verification_note", "verification failed: " + str(exc))
        finally:
            deferred, self._deferred = self._deferred, []
            for row, file_obj in deferred:
                self._finish_file_row(row, file_obj)

    def _process_group(self, final):
        """Evaluated pass, then verification passes, for the queued files.

        Called whenever PENDING_CHUNK_FILES files are queued and once more from
        shutDown() (final=True). Afterwards the group's file objects and result
        rows are released (rows stay only in the report list, which is capped at
        MAX_REPORT_ROWS).

        The group never overlaps a whole-disk pass of the same job (_EvidenceGate).
        """
        gate = _evidence_gate(self.job_id)
        gate.begin_group()
        try:
            self._hash_pending_files(final)
            if self._deferred:
                self._run_verification_passes()
        finally:
            gate.end_group()
        self._groups_done += 1

    def _hash_pending_files(self, final=True):
        """Evaluated pass over the queued files (Table 7/8 policy).

        A partly filled batch (fewer than BATCH_WINDOW small files) is sent only
        when final is True; otherwise it carries over to the next group, so
        every batch except the last one is full, as in Table 8.
        """
        pending, self._pending_files = self._pending_files, []
        for file_obj in pending:
            try:
                if self.context is not None and self.context.isJobCancelled():
                    break
            except _CATCHABLE:
                pass
            try:
                size_bytes = int(file_obj.getSize())
                # Files of 32 MiB and above are sent individually; without
                # batching (C0, C1, C3, R1, R2) every file is one request.
                if not self.config["batching"] or size_bytes >= BATCH_MAX_BYTES:
                    warmed = _warm_content(self.sidecar, file_obj, size_bytes)
                    row = _hash_one(
                        self.sidecar, file_obj, size_bytes, self.context, "File",
                        profile=self.config["profile"],
                        adaptive_transfer=self.config["adaptive_buffer"],
                    )
                    row["cache_control"] = ("untimed warm-up read" if warmed
                                            else "no warm-up read")
                    self._post_file_row(row, file_obj)
                    continue
                # C2/C4: files below 32 MiB go into the batch queue.
                self._batch_queue.append(file_obj)
                if len(self._batch_queue) >= BATCH_WINDOW:
                    batch, self._batch_queue = self._batch_queue, []
                    self._flush_batch(batch)
            except _CATCHABLE as exc:
                _record_for(self, {
                    "status": "error",
                    "name": _safe_name(file_obj),
                    "source_kind": "File",
                    "category": _category(_safe_name(file_obj)),
                    "size_bytes": int(file_obj.getSize()),
                    "error": str(exc),
                })
        if self._batch_queue and final:
            batch, self._batch_queue = self._batch_queue, []
            try:
                self._flush_batch(batch)
            except _CATCHABLE as exc:
                for file_obj in batch:
                    _record_for(self, {
                        "status": "error",
                        "name": _safe_name(file_obj),
                        "source_kind": "File",
                        "category": _category(_safe_name(file_obj)),
                        "size_bytes": int(file_obj.getSize()),
                        "error": "BATCH_FAILED: " + str(exc),
                    })

    def shutDown(self):
        try:
            # Last group: evaluated pass, then the verification passes.
            self._process_group(final=True)
        finally:
            _shutdown_module(self)


class BLAKE3DataSourceIngestModule(DataSourceIngestModule):
    def __init__(self, settings=None):
        self.settings = settings
        self.context = None
        self.sidecar = None
        self.job_id = None

    def startUp(self, context):
        _startup_module(self, context)
        if DIRECT_EVIDENCE_READ:
            passed, message = self.sidecar.path_read_test()
        else:
            passed, message = False, "turned off (BLAKE3_DIRECT_EVIDENCE_READ=0)"
        self.sidecar.direct_read = bool(passed)
        # A failed probe may restart the engine; that is not a run restart.
        self.sidecar.restart_count = 0
        with _JOBS_LOCK:
            _job(self.job_id)["direct_evidence_read"] = message
        if not passed and DIRECT_EVIDENCE_READ:
            self.services.postMessage(IngestMessage.createMessage(
                IngestMessage.MessageType.WARNING, MODULE_NAME,
                "The evidence source will be streamed through Autopsy: " + message))

    def process(self, data_source, progress_bar):
        try:
            try:
                _register_report_listener(self.job_id, data_source)
            except _CATCHABLE as exc:
                self.services.postMessage(IngestMessage.createMessage(
                    IngestMessage.MessageType.WARNING,
                    MODULE_NAME,
                    "Could not register automatic report completion listener: " + str(exc),
                ))
            # The data source is now fully added: show hashed files under
            # "Optimized BLAKE3" while the job runs.
            try:
                _start_live_posting(self.job_id, self.data_source_id, self.context)
            except _CATCHABLE as exc:
                self.services.postMessage(IngestMessage.createMessage(
                    IngestMessage.MessageType.WARNING,
                    MODULE_NAME,
                    "Could not start live posting of BLAKE3 results: " + str(exc),
                ))
            try:
                progress_bar.switchToDeterminate(100)
            except _CATCHABLE:
                pass

            evidence_size = int(data_source.getSize())
            evidence_warmup = _warmup_allowed(
                EVIDENCE_CACHE_WARMUP, evidence_size, EVIDENCE_WARMUP_MAX_BYTES)
            # Raw single-file image: the engine reads the image file itself for
            # every timed pass (_direct_image_path); otherwise it is streamed.
            image_path = (_direct_image_path(data_source)
                          if getattr(self.sidecar, "direct_read", False) else None)
            verification_count = len(VERIFICATION_PROFILES) if self.verification else 0
            phase_count = (2 if evidence_warmup else 1) + verification_count

            def phase_progress(phase_index):
                # One progress_bar update per percent, not per transfer chunk.
                last = [-1]

                def progress(done, total):
                    if total:
                        try:
                            fraction = float(done) / float(total)
                            percent = int(
                                ((float(phase_index) + fraction) / float(phase_count))
                                * 100.0
                            )
                            percent = min(100, max(0, percent))
                            if percent != last[0]:
                                last[0] = percent
                                progress_bar.progress(percent)
                        except _CATCHABLE:
                            pass
                return progress

            profile = self.config["profile"]
            adaptive = self.config["adaptive_buffer"]
            measured_phase = 0
            warmup = None
            # Every whole-disk pass runs while none of this job's file groups is
            # being hashed, so the evaluated pass and the verification passes
            # share the computer under the same conditions (_EvidenceGate).
            def say(text, percent=None):
                # The Autopsy progress line; direct passes send no progress of
                # their own, so each pass names itself when it starts.
                try:
                    if percent is None:
                        progress_bar.progress(text)
                    else:
                        progress_bar.progress(text, int(percent))
                except _CATCHABLE:
                    pass

            direct_note = (" (read directly by the engine; this line updates when the pass ends)"
                           if image_path else "")
            say("Waiting for files being hashed to finish (up to %d s)" % EVIDENCE_GATE_MAX_WAIT_S)
            gate = _evidence_gate(self.job_id)
            alone = gate.begin_evidence(EVIDENCE_GATE_MAX_WAIT_S, lambda: _is_cancelled(self.context))
            try:
                if evidence_warmup:
                    say("Disk image: untimed warm-up read through Autopsy", 0)
                    # Untimed pass that loads the image into the file cache. It is
                    # always streamed through Autopsy, so with a direct read its
                    # digest also confirms that the image file holds exactly the
                    # bytes Autopsy reads for this data source.
                    warmup = _hash_one(
                        self.sidecar,
                        data_source,
                        int(data_source.getSize()),
                        self.context,
                        "Evidence source warm-up",
                        phase_progress(0),
                        profile=profile,
                        adaptive_transfer=adaptive,
                    )
                    measured_phase = 1
                if warmup is not None and warmup.get("status") != "ok":
                    row = warmup
                    row["source_kind"] = "Evidence source"
                    row["error"] = "CACHE_WARMUP_FAILED: " + str(
                        warmup.get("error", "unknown error")
                    )
                else:
                    say("Disk image: %s pass, 1 of %d%s" % (
                        _configuration_short_name(self.code), 1 + verification_count, direct_note),
                        100.0 * measured_phase / phase_count)
                    row = _hash_one(
                        self.sidecar,
                        data_source,
                        int(data_source.getSize()),
                        self.context,
                        "Evidence source",
                        phase_progress(measured_phase),
                        profile=profile,
                        adaptive_transfer=adaptive,
                        image_path=image_path,
                    )
                    if warmup is not None:
                        row["cache_control"] = "one complete unmeasured warm-up pass"
                        row["warmup_elapsed_ms"] = warmup.get("end_to_end_elapsed_ms", "")
                        row["warmup_digest_matches"] = bool(
                            row.get("digest")
                            and warmup.get("digest")
                            and str(row.get("digest")).lower()
                            == str(warmup.get("digest")).lower()
                        )
                        if row.get("status") == "ok" and not row["warmup_digest_matches"]:
                            row["status"] = "error"
                            row["error"] = "WARMUP_DIGEST_MISMATCH"
                if EVIDENCE_CACHE_WARMUP and not evidence_warmup:
                    row["warmup_skipped"] = True
                    row["cache_control"] = (
                        "warm-up skipped: %s is larger than the %s warm-up limit, so it "
                        "cannot stay cached; every pass reads from disk"
                        % (_format_bytes(evidence_size), _format_bytes(EVIDENCE_WARMUP_MAX_BYTES)))
                if image_path:
                    row["evidence_read"] = "read directly from %s by the engine" % image_path
                elif not getattr(self.sidecar, "direct_read", False):
                    with _JOBS_LOCK:
                        reason = _job(self.job_id).get("direct_evidence_read", "")
                    row["evidence_read"] = "streamed through Autopsy (%s)" % (
                        reason or "the engine's direct-read check did not run")
                else:
                    row["evidence_read"] = (
                        "streamed through Autopsy (the data source is not one raw image "
                        "file (.dd, .raw, .img, .bin, .iso, .001) of exactly %s bytes)"
                        % _format_count(evidence_size))
                row["configuration"] = self.code
                row["evidence_ran_alone"] = bool(alone)
                if row["status"] == "ok" and self.verification:
                    def verification_progress(index, total):
                        name = _PASS_NAMES.get(VERIFICATION_PROFILES[index][0], "verification")
                        say("Disk image: %s pass, %d of %d%s" % (name, index + 2, total + 1, direct_note),
                            100.0 * (index + measured_phase + 1) / phase_count)
                        return phase_progress(index + measured_phase + 1)

                    comparison = _comparison_hashes(
                        self.sidecar,
                        data_source,
                        int(data_source.getSize()),
                        self.context,
                        progress_factory=verification_progress,
                        image_path=image_path,
                    )
                    row.update(comparison)
                    _apply_verification(row, self.code)
            finally:
                gate.end_evidence()
            _record_for(self, row)
            if row["status"] == "ok" and self.config["algorithm"] == "BLAKE3":
                row["configuration_label"] = self.config["label"]
                _queue_artifact(
                    self.job_id, self.data_source_id, self.blackboard, data_source, row
                )
        except _CATCHABLE as exc:
            _record_for(self, {
                "status": "error",
                "name": _safe_name(data_source),
                "source_kind": "Evidence source",
                "category": _category(_safe_name(data_source)),
                "size_bytes": int(data_source.getSize()),
                "error": str(exc),
            })
        return IngestModule.ProcessResult.OK

    def shutDown(self):
        _shutdown_module(self)


def _escape(value):
    return (
        str(value if value is not None else "")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )


def _cell(row, key, fallback=""):
    value = row.get(key, fallback)
    return _escape(value if value not in (None, "") else fallback)


def _generate_report_minimal(job_id):
    with _JOBS_LOCK:
        stats = dict(_job(job_id))
        stats["rows"] = list(stats["rows"])
    try:
        case = Case.getCurrentCase()
        report_dir = str(case.getReportDirectory())
        if not os.path.isdir(report_dir):
            os.makedirs(report_dir)
        stamp = datetime.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
        stem = "BLAKE3_Forensic_Report_job_%s_%s" % (job_id, stamp)
        html_path = os.path.join(report_dir, stem + ".html")
        json_path = os.path.join(report_dir, stem + ".json")
        stats["file_list_csv"] = _finish_file_list(job_id, report_dir, stem)
        total_mib = float(stats["bytes"]) / (1024.0 * 1024.0)
        total_seconds = float(stats["elapsed_ms"]) / 1000.0
        aggregate = total_mib / total_seconds if total_seconds > 0.0 else 0.0

        body_rows = []
        for row in stats["rows"]:
            body_rows.append(
                "<tr><td>%s</td><td>%s</td><td>%s</td><td class='num'>%s</td>"
                "<td class='digest'>%s</td><td class='num'>%s</td><td class='num'>%s</td>"
                "<td class='num'>%s</td><td class='num'>%s</td><td class='num'>%s</td>"
                "<td class='digest'>%s</td><td class='digest'>%s</td>"
                "<td>%s</td></tr>" % (
                    _cell(row, "source_kind"), _cell(row, "category"), _cell(row, "name"),
                    _cell(row, "size_bytes", "0"), _cell(row, "digest", "N/A"),
                    _cell(row, "end_to_end_elapsed_ms", "N/A"),
                    _cell(row, "throughput_mb_s", "N/A"),
                    _cell(row, "cpu_utilization_percent", "N/A"),
                    _cell(row, "peak_rss_mb", "N/A"), _cell(row, "threads_used", "N/A"),
                    _cell(row, "md5", "Not available"),
                    _cell(row, "sha256", "Not available"),
                    _cell(row, "status"),
                )
            )
        html = """<!doctype html><html><head><meta charset='utf-8'>
<title>BLAKE3 Forensic Hash Report</title><style>
body{font:14px Segoe UI,Arial,sans-serif;margin:32px;color:#18202a}h1{margin-bottom:4px}
.meta,.note{background:#f4f7fa;border:1px solid #dce3ea;padding:14px;margin:16px 0}
.cards{display:flex;gap:12px;flex-wrap:wrap}.card{border:1px solid #dce3ea;padding:12px;min-width:145px}
.card b{display:block;font-size:22px}table{border-collapse:collapse;width:100%%;font-size:12px}
th,td{border:1px solid #dce3ea;padding:6px;vertical-align:top}th{background:#23364d;color:white;position:sticky;top:0}
.num{text-align:right;white-space:nowrap}.digest{font-family:Consolas,monospace;word-break:break-all}
</style></head><body><h1>BLAKE3 Forensic Hash Report</h1>
<div class='meta'><b>Module:</b> %(module)s %(version)s<br><b>Configuration:</b> %(configuration)s<br>
<b>Generated (UTC):</b> %(generated)s<br>
<b>Engine path:</b> %(engine_path)s<br><b>Engine SHA-256:</b> <span class='digest'>%(engine_sha256)s</span><br>
<b>Startup validation:</b> %(self_test)s</div>
<div class='cards'><div class='card'>Hashed<b>%(hashed)s</b></div><div class='card'>Errors<b>%(errors)s</b></div>
<div class='card'>Skipped<b>%(skipped)s</b></div><div class='card'>Bytes hashed<b>%(bytes)s</b></div>
<div class='card'>Aggregate E2E MiB/s<b>%(aggregate).3f</b></div></div>
<div class='note'><b>Measurement scope.</b> End-to-end timing includes Autopsy Content.read(), transfer to the
engine over the persistent data stream, hashing, and result parsing. MD5 and SHA-256 columns come from the
verification passes when they ran. This is the fallback report, written because the full report could not be
generated; the JSON audit file next to it holds every recorded value.
The engine executable SHA-256 above supports reproducibility and chain-of-custody documentation.</div>
<p>Detailed rows omitted because of report safety limit: %(omitted)s</p>
<table><thead><tr><th>Kind</th><th>Category</th><th>Name</th><th>Bytes</th><th>BLAKE3</th>
<th>E2E ms</th><th>E2E MiB/s</th><th>CPU %%</th><th>Peak RSS MiB</th><th>Threads</th>
<th>MD5</th><th>SHA-256</th><th>Status</th></tr></thead>
<tbody>%(rows)s</tbody></table></body></html>""" % {
            "module": _escape(MODULE_NAME), "version": _escape(MODULE_VERSION),
            "configuration": _escape(stats.get("configuration_label", "")),
            "generated": _escape(datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")),
            "engine_path": _escape(stats.get("engine_path", "")),
            "engine_sha256": _escape(stats.get("engine_sha256", "")),
            "self_test": _escape(stats.get("self_test", "")), "hashed": stats["hashed"],
            "errors": stats["errors"], "skipped": stats["skipped"], "bytes": stats["bytes"],
            "aggregate": aggregate, "omitted": stats["rows_omitted"], "rows": "".join(body_rows),
        }
        output = open(html_path, "wb")
        try:
            output.write(html)
        finally:
            output.close()
        audit = open(json_path, "w")
        try:
            audit.write(json.dumps(_audit_stats(stats), indent=2, sort_keys=True))
        finally:
            audit.close()
        try:
            case.addReport(JFile(html_path), MODULE_NAME, "BLAKE3 Forensic Hash Report")
        except _CATCHABLE:
            pass
        IngestServices.getInstance().postMessage(IngestMessage.createMessage(
            IngestMessage.MessageType.INFO,
            MODULE_NAME,
            "BLAKE3 HTML and JSON reports saved: " + html_path,
        ))
        return html_path
    except _CATCHABLE as exc:
        try:
            print("BLAKE3 minimal report generation failed:\n" + traceback.format_exc())
        except _CATCHABLE:
            pass
        try:
            IngestServices.getInstance().postMessage(IngestMessage.createMessage(
                IngestMessage.MessageType.ERROR, MODULE_NAME, "Report generation failed: " + str(exc)
            ))
        except _CATCHABLE:
            pass
        return None


def _format_bytes(byte_count):
    try:
        value = float(byte_count)
    except _CATCHABLE:
        return "N/A"
    units = ["bytes", "KiB", "MiB", "GiB", "TiB"]
    unit = units[0]
    for candidate in units:
        unit = candidate
        if value < 1024.0 or candidate == units[-1]:
            break
        value /= 1024.0
    if unit == "bytes":
        return "%d bytes" % int(value)
    return "%.2f %s" % (value, unit)


def _format_ms(milliseconds):
    try:
        value = float(milliseconds)
    except _CATCHABLE:
        return "N/A"
    if value >= 1000.0:
        return "%.2f s" % (value / 1000.0)
    return "%.3f ms" % value


def _format_seconds(milliseconds):
    try:
        return "%.3f s" % (float(milliseconds) / 1000.0)
    except _CATCHABLE:
        return "N/A"


def _format_rate(rate):
    """Adaptive throughput formatting (MiB/s, scaling up to GiB/s or TiB/s)."""
    try:
        value = float(rate)
    except _CATCHABLE:
        return "N/A"
    if value >= 1024.0 * 1024.0:
        return "%.2f TiB/s" % (value / (1024.0 * 1024.0))
    if value >= 1024.0:
        return "%.2f GiB/s" % (value / 1024.0)
    if value < 1.0 and value > 0.0:
        return "%.2f KiB/s" % (value * 1024.0)
    return "%.2f MiB/s" % value


def _format_percent(value):
    try:
        return "%.2f %%" % float(value)
    except _CATCHABLE:
        return "N/A"


def _format_mib(value_mib):
    """Adaptive memory formatting. Input is always in MiB; output scales to
    KiB/MiB/GiB so small and large peak-memory readings are both legible,
    instead of always showing a fixed 'MiB' unit."""
    try:
        value = float(value_mib)
    except _CATCHABLE:
        return "N/A"
    if value < 0.0:
        return "N/A"
    if value == 0.0:
        return "0 KiB"
    if value < 1.0:
        return "%.2f KiB" % (value * 1024.0)
    if value < 1024.0:
        return "%.2f MiB" % value
    return "%.2f GiB" % (value / 1024.0)


def _format_duration(milliseconds):
    """Human-readable duration: '0.42 ms', '54.62 s', '1 min 52 s', '1 hr 5 min'."""
    try:
        value = float(milliseconds)
    except _CATCHABLE:
        return "N/A"
    if value < 0.0:
        return "N/A"
    if value < 1000.0:
        return "%.2f ms" % value
    seconds = value / 1000.0
    if round(seconds, 2) < 60.0:
        return "%.2f s" % seconds
    whole = int(round(seconds))
    if whole < 3600:
        return "%d min %d s" % (whole // 60, whole % 60)
    minutes = int(round(seconds / 60.0))
    return "%d hr %d min" % (minutes // 60, minutes % 60)


def _format_count(value):
    try:
        return "{:,}".format(int(value))
    except _CATCHABLE:
        return _escape(value)


# Plain-language labels for the skip reasons recorded by the module. The
# original wording is kept in the file list CSV and the JSON audit file.
_SKIP_REASON_LABELS = (
    ("Directory entry", "Folder &ndash; contains no file data to hash"),
    ("Unallocated space block", "Unallocated space &ndash; free or deleted disk area, not an actual file"),
    ("Unused space block", "Unused space &ndash; reserved disk area, not an actual file"),
    ("Autopsy could not read", "Unreadable file &ndash; the content could not be fully read, so no hash was recorded"),
)


def _skip_reason_label(reason):
    """HTML-safe, plain-language label for a recorded skip reason."""
    text = str(reason or "").strip()
    for prefix, label in _SKIP_REASON_LABELS:
        if text.startswith(prefix):
            return label
    return _escape(text or "Other")


def _configuration_name(code):
    """Configuration name for the report, without the internal C0-C4/R1-R2 code."""
    code = _normalize_configuration(code)
    if code == "C4":
        return "Full optimized BLAKE3 implementation"
    label = CONFIGURATIONS[code]["label"]
    parts = label.split(" ", 1)
    return parts[1] if len(parts) == 2 else label


def _configuration_short_name(code):
    """Short algorithm name used in the Speed Comparison table."""
    code = _normalize_configuration(code)
    configuration = CONFIGURATIONS[code]
    if configuration["algorithm"] != "BLAKE3":
        return "%s (reference run)" % configuration["algorithm"]
    return {
        "C0": "BLAKE3 (standard settings)",
        "C1": "BLAKE3 (buffer sizing only)",
        "C2": "BLAKE3 (batching only)",
        "C3": "BLAKE3 (threading only)",
    }.get(code, "Optimized BLAKE3")


def _configuration_summary(code):
    """One-line technique summary shown under the algorithm name."""
    configuration = CONFIGURATIONS[_normalize_configuration(code)]
    if configuration["algorithm"] != "BLAKE3":
        return "1 MiB buffer"
    parts = ["Adaptive buffer" if configuration["adaptive_buffer"] else "1 MiB buffer"]
    if configuration["batching"]:
        parts.append("small-file batching")
    parts.append("multi-threaded" if configuration["profile"] in (
        "blake3_threads_only", "blake3_optimized") else "single thread")
    return " &middot; ".join(parts)


def _speedup_class(text):
    """Deterministic (non-JS) coloring for a rendered speedup label."""
    label = str(text or "").strip()
    if label == "N/A" or label.startswith("Equivalent"):
        return "speedup-equal"
    if label.startswith("Evaluated") or label.startswith("Optimized"):
        return "speedup-win"
    return "speedup-loss"


def _numeric(row, key):
    try:
        return float(row.get(key))
    except _CATCHABLE:
        return None


def _format_speedup(comparison_ms, optimized_ms, comparison_label="Comparison",
                    evaluated_label="Evaluated run"):
    try:
        comparison = float(comparison_ms)
        optimized = float(optimized_ms)
        if comparison <= 0.0 or optimized <= 0.0:
            return "N/A"
        ratio = comparison / optimized
        if abs(ratio - 1.0) < 0.005:
            return "Equivalent (1.00x)"
        if ratio > 1.0:
            return "%s %.2fx faster" % (evaluated_label, ratio)
        return "%s %.2fx faster" % (comparison_label, 1.0 / ratio)
    except _CATCHABLE:
        return "N/A"


def _algorithm_rows(file_rows, prefix):
    """Every file row where this algorithm actually produced a digest."""
    if prefix == "optimized":
        return [row for row in file_rows if row.get("status") == "ok"]
    return [row for row in file_rows if row.get(prefix + "_status") == "ok"]


def _empty_algorithm_totals(error=None):
    """Zeroed totals shape, used whenever _algorithm_job_totals can't compute
    a real answer -- keeps every downstream consumer (Executive Summary,
    Speed Comparison row, _files_included_label, _format_speedup) working
    against the same dict shape instead of raising further down the line."""
    totals = {
        "file_count": 0,
        "includes_evidence": False,
        "bytes": 0,
        "elapsed_ms": 0.0,
        "throughput_mb_s": 0.0,
        "average_cpu": None,
        "peak_rss": None,
    }
    if error is not None:
        totals["error"] = str(error)
    return totals


def _algorithm_job_totals(file_rows, evidence, prefix):
    """Total bytes/time/CPU/RSS for one algorithm across every file it
    processed during this job, plus the evidence-source pass (when that
    algorithm also completed on the evidence source). Every algorithm is
    totaled the exact same way, so the numbers line up with each other and
    with the Executive Summary's overall hashing-speed figure.

    Never raises: any single malformed row (batch-mode or otherwise) is
    excluded from the sums rather than aborting the whole report, since this
    function's output feeds both the Executive Summary and every row of the
    Speed Comparison table.
    """
    try:
        rows_ok = _algorithm_rows(file_rows, prefix)
        if prefix == "optimized":
            elapsed_key = "end_to_end_elapsed_ms"
            cpu_key = "cpu_utilization_percent"
            samples_key = "cpu_samples"
            rss_key = "peak_rss_mb"
            evidence_ok = evidence.get("status") == "ok"
        else:
            elapsed_key = prefix + "_elapsed_ms"
            cpu_key = prefix + "_cpu_utilization_percent"
            samples_key = prefix + "_cpu_samples"
            rss_key = prefix + "_peak_rss_mb"
            evidence_ok = evidence.get(prefix + "_status") == "ok"

        total_bytes = 0
        total_elapsed = 0.0
        cpu_values = []
        rss_values = []
        file_count = 0
        for row in rows_ok:
            try:
                total_bytes += int(row.get("size_bytes", 0))
                total_elapsed += _numeric(row, elapsed_key) or 0.0
                cpu_value = _numeric(row, cpu_key)
                if cpu_value is not None:
                    cpu_values.append(cpu_value)
                rss_value = _numeric(row, rss_key)
                if rss_value is not None:
                    rss_values.append(rss_value)
                file_count += 1
            except _CATCHABLE:
                # Skip just this one malformed row; still total the rest.
                continue

        if evidence_ok:
            total_bytes += int(evidence.get("size_bytes", 0))
            total_elapsed += _numeric(evidence, elapsed_key) or 0.0
            evidence_cpu = _numeric(evidence, cpu_key)
            evidence_rss = _numeric(evidence, rss_key)
            if evidence_cpu is not None:
                cpu_values.append(evidence_cpu)
            if evidence_rss is not None:
                rss_values.append(evidence_rss)

        rate = (
            (float(total_bytes) / (1024.0 * 1024.0)) / (total_elapsed / 1000.0)
            if total_elapsed > 0.0 else 0.0
        )
        return {
            "file_count": file_count,
            "includes_evidence": evidence_ok,
            "bytes": total_bytes,
            "elapsed_ms": total_elapsed,
            "throughput_mb_s": rate,
            "average_cpu": _run_cpu_mean(
                rows_ok + ([evidence] if evidence_ok else []), cpu_key, samples_key)[0],
            "peak_rss": max(rss_values) if rss_values else None,
        }
    except _CATCHABLE as exc:
        return _empty_algorithm_totals(exc)


def _files_included_label(totals):
    """Items in a Speed Comparison total: the files plus the evidence source."""
    return _format_count(totals["file_count"] + (1 if totals["includes_evidence"] else 0))


def _with_evidence(view, evidence, prefix):
    """A pass's file totals plus its evidence-source (whole-disk) pass, when that ran.

    Used by the Speed Comparison table, so every algorithm's time, throughput,
    CPU and peak memory cover the same items: the files and the evidence source.
    """
    combined = dict(view)
    keys = [k for k in _ALGORITHM_KEYS if k[0] == prefix][0]
    _prefix, elapsed_key, cpu_key, samples_key, rss_key = keys
    status_key = "status" if prefix == "optimized" else prefix + "_status"
    if not evidence or evidence.get(status_key) != "ok":
        return combined
    elapsed = _number(evidence.get(elapsed_key))
    if elapsed is None:
        return combined
    combined["includes_evidence"] = True
    combined["bytes"] = int(view["bytes"]) + int(evidence.get("size_bytes", 0) or 0)
    combined["elapsed_ms"] = float(view["elapsed_ms"]) + elapsed
    combined["throughput_mb_s"] = (
        (combined["bytes"] / 1048576.0) / (combined["elapsed_ms"] / 1000.0)
        if combined["elapsed_ms"] > 0 else 0.0)
    cpu = _number(evidence.get(cpu_key))
    if cpu is not None:
        samples = _number(evidence.get(samples_key))
        samples = int(samples) if samples and samples > 0 else 1
        weighted = (view["average_cpu"] or 0.0) * view["cpu_samples"] + cpu * samples
        combined["cpu_samples"] = view["cpu_samples"] + samples
        combined["average_cpu"] = weighted / combined["cpu_samples"]
    rss = _number(evidence.get(rss_key))
    if rss is not None and (view["peak_rss"] is None or rss > view["peak_rss"]):
        combined["peak_rss"] = rss
    return combined


def _local_timestamp():
    """Wall-clock timestamp on the examiner's own machine, with timezone label."""
    now = datetime.datetime.now()
    try:
        tz_name = time.tzname[time.localtime().tm_isdst > 0]
    except _CATCHABLE:
        tz_name = ""
    stamp = now.strftime("%Y-%m-%d %H:%M:%S")
    return (stamp + " " + tz_name).strip()


def _local_file_stamp():
    return datetime.datetime.now().strftime("%Y%m%d_%H%M%S")


def _safe_case_name():
    try:
        return str(Case.getCurrentCase().getName())
    except _CATCHABLE:
        return "Unknown Case"


def _safe_examiner():
    try:
        value = Case.getCurrentCase().getExaminer()
        return str(value) if value else "Not set"
    except _CATCHABLE:
        return "Not set"


def _status_badge(status):
    status_text = str(status or "unknown")
    badge_class = "badge-green" if status_text == "ok" else (
        "badge-amber" if status_text == "skipped" else "badge-red"
    )
    return '<span class="badge %s">%s</span>' % (
        badge_class, _escape(status_text.upper())
    )


def _show_report_popup(report_path):
    """Offer to open the completed report on Swing's UI thread."""

    def _show():
        try:
            options = ["Open Report", "OK"]
            choice = JOptionPane.showOptionDialog(
                None,
                "BLAKE3 forensic report is ready:\n\n" + report_path,
                "BLAKE3 Hash Report Ready",
                JOptionPane.DEFAULT_OPTION,
                JOptionPane.INFORMATION_MESSAGE,
                None,
                options,
                options[1],
            )
            if choice == 0:
                if Desktop.isDesktopSupported():
                    Desktop.getDesktop().open(JFile(report_path))
                else:
                    JOptionPane.showMessageDialog(
                        None,
                        "Automatic opening is not supported. Report saved at:\n" + report_path,
                        "BLAKE3 Hash Report",
                        JOptionPane.INFORMATION_MESSAGE,
                    )
        except _CATCHABLE as exc:
            try:
                IngestServices.getInstance().postMessage(
                    IngestMessage.createMessage(
                        IngestMessage.MessageType.WARNING,
                        MODULE_NAME,
                        "Could not display/open the report: " + str(exc),
                    )
                )
            except _CATCHABLE:
                pass

    try:
        SwingUtilities.invokeLater(_show)
    except _CATCHABLE as exc:
        try:
            IngestServices.getInstance().postMessage(
                IngestMessage.createMessage(
                    IngestMessage.MessageType.WARNING,
                    MODULE_NAME,
                    "Could not schedule the report dialog: " + str(exc),
                )
            )
        except _CATCHABLE:
            pass


def _configuration_description(code):
    """Processing method of one configuration, in plain technical wording."""
    configuration = CONFIGURATIONS[_normalize_configuration(code)]
    if configuration["algorithm"] != "BLAKE3":
        return ("Files are read with a fixed 1 MiB buffer and hashed with %s, "
                "one file per engine request." % configuration["algorithm"])
    limit_text = _tier_size_text(_SMALL_FILE_LIMIT)
    sentences = []
    if configuration["adaptive_buffer"]:
        tiers = sorted(BUFFER_TIERS)
        if tiers:
            sentences.append("The read buffer is sized to each file, from %s up to %s." % (
                _tier_size_text(tiers[0]), _tier_size_text(tiers[-1])))
        else:
            sentences.append("The read buffer is sized to each file.")
        stream_parts = []
        if STREAM_BUFFER_CAP:
            stream_parts.append("Data is streamed from Autopsy in blocks of up to %s"
                                % _tier_size_text(STREAM_BUFFER_CAP))
        if READ_AHEAD:
            stream_parts.append("files of %s or larger are read ahead on a separate thread"
                                % limit_text)
        if stream_parts:
            text = ", and ".join(stream_parts) + "."
            sentences.append(text[0].upper() + text[1:])
    else:
        sentences.append("Files are read with a fixed 1 MiB buffer.")
    if configuration["batching"]:
        sentences.append(
            "Files smaller than %s are grouped into batches of up to %d per engine "
            "request to reduce per-file overhead." % (limit_text, BATCH_WINDOW))
    else:
        sentences.append("Each file is sent to the engine as a separate request.")
    if configuration["profile"] in ("blake3_threads_only", "blake3_optimized"):
        text = ("Files of %s or larger are hashed in parallel across all physical "
                "CPU cores" % limit_text)
        if STREAM_THREADS:
            text += " (limited to %d threads)" % STREAM_THREADS
        sentences.append(text + ".")
    else:
        sentences.append("Hashing runs on a single thread.")
    return " ".join(sentences)


def _generate_report(job_id):
    """Render the full forensic report after Autopsy completes the data source."""
    with _JOBS_LOCK:
        stats = dict(_job(job_id))
        stats["rows"] = list(stats["rows"])

    try:
        rows = stats["rows"]
        _refresh_autopsy_hash_checks(rows)
        code = _normalize_configuration(stats.get("configuration"))
        configuration = CONFIGURATIONS[code]
        primary_label = configuration["label"]
        # Run results per data source (Eq. 5, 13, 14) and the trials CSV row(s).
        summaries = _run_summaries(stats, _readable_file_count)
        try:
            for summary in summaries:
                summary["case"] = _safe_case_name()
            trials_csv = _append_trial_rows(summaries) if summaries else "no rows recorded"
        except _CATCHABLE as exc:
            trials_csv = "not written: " + str(exc)
        stats["run_summaries"] = summaries
        stats["trials_csv"] = trials_csv
        run = summaries[0] if summaries else {}
        evidence_rows = [row for row in rows if row.get("source_kind") == "Evidence source"]
        evidence = evidence_rows[-1] if evidence_rows else {}
        # File rows kept for the HTML table (problems plus a sample). Every
        # count and total below comes from the running totals, which cover
        # every file of the job.
        file_rows = [row for row in rows if row.get("source_kind") == "File"]
        totals = _merge_totals(stats.get("totals", {}))
        # Engine read buffer (chunk_size, reported by the engine) against the
        # module's transfer buffer: both come from the same tier table, so any
        # difference means the engine and module were configured differently.
        buffer_checked = totals["buffer_checked"]
        buffer_mismatches = totals["buffer_mismatches"]
        for row in ([evidence] if evidence.get("status") == "ok" else []):
            engine_chunk = _number(row.get("chunk_size"))
            if configuration["adaptive_buffer"]:
                expected_chunk = _adaptive_buffer(int(row.get("size_bytes", 0) or 0))
            else:
                expected_chunk = _number(row.get("transfer_buffer"))
            if engine_chunk is None or expected_chunk is None:
                continue
            buffer_checked += 1
            if int(engine_chunk) != int(expected_chunk):
                buffer_mismatches += 1
        stats["buffer_agreement"] = {"checked": buffer_checked, "mismatches": buffer_mismatches}
        cap_text = (
            "; Autopsy-to-engine transfer blocks capped at %s" % _tier_size_text(STREAM_BUFFER_CAP)
            if STREAM_BUFFER_CAP and configuration["adaptive_buffer"] else "")
        buffer_tiers_text = (
            "%s (engine read buffer)%s; engine buffers matched the tier table on %d of %d hashed items"
            % (_describe_buffer_tiers(), cap_text,
               buffer_checked - buffer_mismatches, buffer_checked))
        optimized_totals = _algorithm_view(totals["algorithms"]["optimized"])
        baseline_totals = _algorithm_view(totals["algorithms"]["baseline_blake3"])
        sha256_totals = _algorithm_view(totals["algorithms"]["sha256"])
        md5_totals = _algorithm_view(totals["algorithms"]["md5"])
        file_bytes = optimized_totals["bytes"]
        file_elapsed_ms = optimized_totals["elapsed_ms"]
        aggregate_rate = optimized_totals["throughput_mb_s"]

        # Readable files and the complete evidence source are evaluated
        # separately (Section 1.5), so these totals cover files only; the
        # evidence source has its own section.
        average_cpu = optimized_totals["average_cpu"]  # Eq. 5
        peak_rss = optimized_totals["peak_rss"]
        reference_counts = dict(totals["reference_counts"])
        autopsy_check_counts = dict(totals["autopsy"])
        short_read_skips = totals["short_read_skips"]
        digest_validation_errors = totals["digest_validation_errors"]
        bytecount_issue_count = short_read_skips + digest_validation_errors
        if bytecount_issue_count == 0:
            bytecount_main = "PASS"
            bytecount_detail = "all bytes accounted for"
        else:
            bytecount_main = "FLAGGED"
            bytecount_detail = "%d file(s) failed verification" % bytecount_issue_count
        bytecount_badge = "badge-green" if bytecount_issue_count == 0 else "badge-red"
        bytecount_main_class = "is-good" if bytecount_issue_count == 0 else "is-bad"

        if evidence.get("warmup_skipped"):
            warmup_main = "SKIPPED"
            warmup_detail = "image larger than the warm-up limit; read from disk"
            warmup_badge = "badge-amber"
            warmup_main_class = "is-warn"
        elif not EVIDENCE_CACHE_WARMUP:
            warmup_main = "DISABLED"
            warmup_detail = "warm-up pass turned off"
            warmup_badge = "badge-amber"
            warmup_main_class = "is-warn"
        elif evidence.get("warmup_digest_matches") is True:
            warmup_main = "PASS"
            warmup_detail = "warm-up digest matched"
            warmup_badge = "badge-green"
            warmup_main_class = "is-good"
        elif evidence.get("warmup_digest_matches") is False:
            warmup_main = "FAIL"
            warmup_detail = "digest mismatch"
            warmup_badge = "badge-red"
            warmup_main_class = "is-bad"
        else:
            warmup_main = "NOT RUN"
            warmup_detail = "no warm-up pass recorded"
            warmup_badge = "badge-amber"
            warmup_main_class = "is-warn"

        baseline_matches = totals["baseline_matches"]
        baseline_mismatches = totals["baseline_mismatches"]
        if configuration["algorithm"] != "BLAKE3":
            baseline_main = "NOT APPLICABLE"
            baseline_badge = "badge-amber"
            baseline_detail = "%s run; checked against its own verification pass" % (
                configuration["algorithm"])
        elif baseline_mismatches > 0:
            baseline_main = "FAIL"
            baseline_badge = "badge-red"
            baseline_detail = "%s matched &middot; %s mismatched" % (
                _format_count(baseline_matches), _format_count(baseline_mismatches))
        elif baseline_matches == 0:
            baseline_main = "NOT RUN"
            baseline_badge = "badge-amber"
            baseline_detail = "verification passes were not run"
        else:
            baseline_main = "PASS"
            baseline_badge = "badge-green"
            baseline_detail = "%s matched &middot; 0 mismatched" % _format_count(baseline_matches)

        self_test_raw = str(stats.get("self_test", "NOT RUN"))
        self_test_passed = self_test_raw.startswith("PASSED")
        self_test_main = "PASS" if self_test_passed else "FAIL"
        self_test_badge = "badge-green" if self_test_passed else "badge-red"
        if ":" in self_test_raw:
            self_test_detail = self_test_raw.split(":", 1)[1].strip()
        else:
            self_test_detail = "" if self_test_passed else self_test_raw

        # Summary: overall result of the integrity checks.
        error_count = totals["error"]
        skipped_count = totals["skipped"]
        success_count = totals["ok"]
        failed_checks = len([flag for flag in (
            not self_test_passed, baseline_main == "FAIL", warmup_main == "FAIL") if flag])
        incomplete_checks = len([flag for flag in (
            baseline_main == "NOT RUN",
            warmup_main in ("SKIPPED", "DISABLED", "NOT RUN")) if flag])
        if failed_checks:
            result_main, result_class = "FLAGGED", "is-bad"
            result_detail = "%d integrity check%s failed" % (
                failed_checks, "" if failed_checks == 1 else "s")
        elif error_count:
            result_main, result_class = "REVIEW", "is-warn"
            result_detail = "checks passed; %s file error%s recorded" % (
                _format_count(error_count), "" if error_count == 1 else "s")
        elif incomplete_checks:
            result_main, result_class = "PARTIAL", "is-warn"
            result_detail = "%d integrity check%s not run" % (
                incomplete_checks, "" if incomplete_checks == 1 else "s")
        else:
            result_main, result_class = "PASS", "is-good"
            result_detail = "all integrity checks passed"

        evidence_name = str(evidence.get("name") or "Data source")
        evidence_ok = evidence.get("status") == "ok"
        evidence_status = "Completed" if evidence_ok else "Not available"
        evidence_status_class = "is-good" if evidence_ok else "is-bad"
        evidence_status_detail = (
            ("digest recorded to the case blackboard" if POST_ARTIFACTS
             else "digest recorded in this report") if evidence_ok
            else "no evidence-source digest was recorded for this job"
        )

        if success_count and file_elapsed_ms:
            hashing_speed_main = _format_duration(file_elapsed_ms)
            hashing_speed_detail = "%s at %s" % (
                _format_bytes(file_bytes), _format_rate(aggregate_rate))
        else:
            hashing_speed_main = "N/A"
            hashing_speed_detail = "no files were hashed"

        # Items hashed by Optimized BLAKE3: the readable files plus the evidence
        # source (disk image), the same items listed under "Optimized BLAKE3" in
        # Data Artifacts.
        evidence_hashed = len([r for r in evidence_rows if r.get("status") == "ok"])
        hashed_items = success_count + evidence_hashed
        hashed_items_detail = "%s errors &middot; %s skipped" % (
            _format_count(error_count), _format_count(skipped_count))
        # Size of the disk image (the evidence source) for the summary.
        image_size_bytes = evidence.get("size_bytes")
        if image_size_bytes in (None, ""):
            image_size_bytes = run.get("data_source_size_bytes")
        if _number(image_size_bytes) is not None:
            image_size_main = _format_bytes(image_size_bytes)
            image_size_detail = "%s bytes &middot; %s" % (
                _format_count(image_size_bytes), _escape(evidence_name))
        else:
            image_size_main = "N/A"
            image_size_detail = "size of the disk image was not recorded"
        primary_name = _configuration_short_name(code)
        primary_algorithm = configuration["algorithm"]

        # ---- Speed comparison -------------------------------------------
        def _cpu_text(value):
            return "%.2f %%" % value if value is not None else "N/A"

        def _rss_text(value):
            return _format_mib(value) if value is not None else "N/A"

        # Speed Comparison totals: the files plus the evidence source (whole disk).
        optimized_speed = _with_evidence(optimized_totals, evidence, "optimized")
        baseline_speed = _with_evidence(baseline_totals, evidence, "baseline_blake3")
        sha256_speed = _with_evidence(sha256_totals, evidence, "sha256")
        md5_speed = _with_evidence(md5_totals, evidence, "md5")

        def _comparison_row(label, summary, algorithm_totals):
            if algorithm_totals["file_count"] == 0 and not algorithm_totals["includes_evidence"]:
                return ""
            speedup_text = _format_speedup(
                algorithm_totals["elapsed_ms"], optimized_speed["elapsed_ms"],
                label, primary_name)
            if speedup_text == "N/A" or speedup_text.startswith("Equivalent"):
                speedup_class = "speedup-equal"
            elif algorithm_totals["elapsed_ms"] > optimized_speed["elapsed_ms"]:
                speedup_class = "speedup-win"
            else:
                speedup_class = "speedup-loss"
            return (
                "<tr><td class=\"algorithm\">%s<span class=\"role\">%s</span></td>"
                "<td class=\"num\">%s</td><td class=\"num\">%s</td>"
                "<td class=\"num\"><strong>%s</strong></td><td class=\"num\">%s</td>"
                "<td class=\"num\">%s</td>"
                "<td><span class=\"speedup %s\">%s</span></td></tr>" % (
                    _escape(label), summary,
                    _files_included_label(algorithm_totals),
                    _escape(_format_duration(algorithm_totals["elapsed_ms"])),
                    _escape(_format_rate(algorithm_totals["throughput_mb_s"])),
                    _escape(_cpu_text(algorithm_totals["average_cpu"])),
                    _escape(_rss_text(algorithm_totals["peak_rss"])),
                    speedup_class, _escape(speedup_text),
                )
            )

        comparison_rows = [
            "<tr class=\"primary-row\"><td class=\"algorithm\">%s<span class=\"role\">%s</span></td>"
            "<td class=\"num\">%s</td><td class=\"num\">%s</td>"
            "<td class=\"num\"><strong>%s</strong></td><td class=\"num\">%s</td>"
            "<td class=\"num\">%s</td>"
            "<td><span class=\"badge badge-blue\">Reference</span></td></tr>" % (
                _escape(primary_name), _configuration_summary(code),
                _files_included_label(optimized_speed),
                _escape(_format_duration(optimized_speed["elapsed_ms"])),
                _escape(_format_rate(optimized_speed["throughput_mb_s"])),
                _escape(_cpu_text(optimized_speed["average_cpu"])),
                _escape(_rss_text(optimized_speed["peak_rss"])),
            )
        ]
        other_rows = (
            _comparison_row("Standard BLAKE3",
                            "Standard implementation &middot; 1 MiB buffer &middot; single thread",
                            baseline_speed)
            + _comparison_row("SHA-256", "1 MiB buffer", sha256_speed)
            + _comparison_row("MD5", "1 MiB buffer", md5_speed)
        )
        if other_rows:
            comparison_rows.append(other_rows)
        else:
            comparison_rows.append(
                "<tr><td colspan='7'>Verification passes were not run, so no "
                "comparison with other algorithms is available.</td></tr>")

        if not stats.get("verification_passes"):
            speed_comparison_note = (
                "Verification passes were turned off for this run, so only the "
                "performance of %s over the readable files and the evidence source is "
                "shown." % _escape(primary_name))
            verification_text = "Turned off"
        elif COMPARE_EVERY_FILE:
            speed_comparison_note = (
                "Performance of %s against standard BLAKE3, SHA-256 and MD5 over the "
                "same readable files plus the evidence source (the whole disk image), "
                "which the Files column counts as one item. %s Figures reflect this "
                "single ingest run." % (
                    _escape(primary_name),
                    "All passes were run under the same conditions with a warm file cache."
                    if FILE_CACHE_WARMUP else
                    "Verification passes run after hashing and may benefit from a warmer "
                    "file cache."))
            verification_text = "Standard BLAKE3, MD5 and SHA-256 computed for every file"
        else:
            speed_comparison_note = (
                "Performance of %s against standard BLAKE3, SHA-256 and MD5. The other "
                "algorithms were run on a sample of up to %s files per category (files of "
                "%s or larger), so the Files column shows how many items each total covers. "
                "Figures reflect this single ingest run." % (
                    _escape(primary_name), COMPARISON_SAMPLE_LIMIT,
                    _escape(_format_bytes(PERFORMANCE_MIN_BYTES))))
            verification_text = (
                "Standard BLAKE3, MD5 and SHA-256 computed for a sample of up to %s files "
                "per category" % INTEGRITY_SAMPLE_LIMIT)

        # ---- Files overview ---------------------------------------------
        category_counts = dict(totals["categories"])
        category_rows = []
        for category in sorted(category_counts.keys()):
            category_rows.append("<tr><td>%s</td><td class='num'>%s</td></tr>" % (
                _escape(category), _format_count(category_counts[category])))
        if not category_rows:
            category_rows.append("<tr><td colspan='2'>No successfully hashed files.</td></tr>")

        skip_labels = {}
        for reason, count in dict(totals["skip_reasons"]).items():
            label = _skip_reason_label(reason)
            skip_labels[label] = skip_labels.get(label, 0) + count
        skip_rows = []
        for label in sorted(skip_labels.keys()):
            skip_rows.append("<tr><td>%s</td><td class='num'>%s</td></tr>" % (
                label, _format_count(skip_labels[label])))
        if not skip_rows:
            skip_rows.append("<tr><td colspan='2'>No files skipped.</td></tr>")

        # ---- Full per-file log (evidence source first, then files) ------
        def _digest_line(label, digest, badge="", main=False):
            return "<div class=\"dg%s\"><span class=\"dg-k\">%s</span><code>%s</code>%s</div>" % (
                " dg-main" if main else "", label, digest, badge)

        def _autopsy_badge(row, prefix):
            state = row.get(prefix + "_matches_autopsy")
            if state is True:
                return '<span class="badge badge-green badge-sm">AUTOPSY MATCH</span>'
            if state is False:
                return '<span class="badge badge-red badge-sm">AUTOPSY MISMATCH</span>'
            return ""

        def _metric(row, key, formatter):
            value = _numeric(row, key)
            return _escape(formatter(value)) if value is not None else "N/A"

        def _log_row(row, is_evidence):
            status = str(row.get("status") or "")
            name_html = '<span class="item-name">%s</span>' % _cell(row, "name", "(unnamed)")
            if is_evidence:
                kind_html = "Evidence source"
            else:
                kind_html = _cell(row, "category", "Other")
                if row.get("batch_mode"):
                    kind_html += (
                        ' &middot; <span class="badge badge-amber badge-sm" style="margin-left:0" '
                        'title="Small file hashed in a batch; its time is a share of the '
                        'batch request">BATCHED</span>')
            name_html += '<span class="item-kind">%s</span>' % kind_html
            if status == "skipped":
                name_html += '<span class="item-reason">%s</span>' % _skip_reason_label(
                    row.get("reason"))
            elif status != "ok" and row.get("error"):
                name_html += '<span class="item-error">%s</span>' % _cell(row, "error")

            digest_html = []
            if status == "skipped" or not row.get("digest"):
                digest_html.append(_digest_line(primary_algorithm, "N/A"))
            else:
                digest_html.append(_digest_line(
                    primary_algorithm, _cell(row, "digest"), main=True))
                if row.get("baseline_blake3_digest"):
                    if row.get("baseline_blake3_matches") is True:
                        badge = '<span class="badge badge-green badge-sm">MATCH</span>'
                    elif row.get("baseline_blake3_status") == "ok" and primary_algorithm == "BLAKE3":
                        badge = '<span class="badge badge-red badge-sm">MISMATCH</span>'
                    else:
                        badge = ""
                    digest_html.append(_digest_line(
                        "Standard", _cell(row, "baseline_blake3_digest"), badge))
                for label, prefix in (("MD5", "md5"), ("SHA-256", "sha256")):
                    digest = row.get(prefix) or row.get(prefix + "_digest")
                    if digest:
                        digest_html.append(_digest_line(
                            label, _escape(digest), _autopsy_badge(row, prefix)))

            return (
                "<tbody class='item%s'><tr><td>%s</td><td class='num'>%s</td>"
                "<td class='num'>%s</td><td class='num'>%s</td><td class='num'>%s</td>"
                "<td class='num'>%s</td><td>%s</td></tr>"
                "<tr class='dg-row'><td colspan='7'>%s</td></tr></tbody>" % (
                    " evidence" if is_evidence else "",
                    name_html,
                    _escape(_format_bytes(row.get("size_bytes", 0) or 0)),
                    _metric(row, "end_to_end_elapsed_ms", _format_duration),
                    _metric(row, "throughput_mb_s", _format_rate),
                    _metric(row, "cpu_utilization_percent", _format_percent),
                    _metric(row, "peak_rss_mb", _format_mib),
                    _status_badge(status),
                    "\n".join(digest_html),
                )
            )

        detail_rows = []
        for is_evidence, source_rows in ((True, evidence_rows), (False, file_rows)):
            for row in source_rows:
                try:
                    detail_rows.append(_log_row(row, is_evidence))
                except _CATCHABLE as exc:
                    detail_rows.append(
                        "<tbody><tr><td>%s</td><td colspan='6'>Row unavailable: %s</td></tr></tbody>"
                        % (_escape(row.get("name", "(unnamed)")), _escape(str(exc))))

        # ---- Run details ------------------------------------------------
        if buffer_checked:
            buffer_check_text = "Engine used the expected buffer size for %s of %s items" % (
                _format_count(buffer_checked - buffer_mismatches), _format_count(buffer_checked))
        else:
            buffer_check_text = "Not checked"
        if evidence.get("simd_tier") or evidence.get("threads_used"):
            threads_value = str(evidence.get("threads_used") or "N/A")
            engine_text = "%s &middot; %s thread%s" % (
                _cell(evidence, "simd_tier", "Native runtime dispatch"),
                _escape(threads_value), "" if threads_value == "1" else "s")
        else:
            engine_text = "N/A"

        def _autopsy_summary(algorithm):
            counts = autopsy_check_counts[algorithm]
            return "%s available &middot; %s matched &middot; %s mismatched" % (
                _format_count(counts["available"]), _format_count(counts["matches"]),
                _format_count(counts["mismatches"]))

        completeness_text = (
            "%s of readable files hashed" % _format_percent(run.get("completeness_percent"))
            if run.get("completeness_percent") not in ("", None) else "N/A")
        agreement_text = (
            _format_percent(run.get("digest_agreement_percent"))
            if run.get("digest_agreement_percent") not in ("", None)
            else "Not available (no standard BLAKE3 comparison in this run)")
        readable_files = run.get("readable_files", "")
        readable_text = _format_count(readable_files) if readable_files not in ("", None) else "Unknown"

        case_name = _safe_case_name()
        examiner = _safe_examiner()
        generated = _local_timestamp()
        report_dir = str(Case.getCurrentCase().getReportDirectory())
        if not os.path.isdir(report_dir):
            os.makedirs(report_dir)
        logo_source = os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "autopsy-logo.png"
        )
        logo_path = os.path.join(report_dir, "autopsy-logo.png")
        if os.path.isfile(logo_source):
            try:
                shutil.copyfile(logo_source, logo_path)
            except _CATCHABLE:
                pass
        safe_stem = "".join([
            character if character.isalnum() else "_" for character in evidence_name
        ]).strip("_") or "Data_Source"
        stamp = _local_file_stamp()
        html_path = os.path.join(
            report_dir, "BLAKE3_Hash_Report_%s_%s.html" % (safe_stem, stamp)
        )
        file_list_path = _finish_file_list(
            job_id, report_dir, "BLAKE3_Hash_Report_%s_%s" % (safe_stem, stamp))
        stats["file_list_csv"] = file_list_path
        file_list_name = os.path.basename(file_list_path) if file_list_path else ""
        listed_rows = len(file_rows) + len(evidence_rows)
        recorded_items = success_count + error_count + skipped_count + len(evidence_rows)
        if listed_rows >= recorded_items:
            table_scope = "This table lists all %s recorded items." % _format_count(recorded_items)
        else:
            table_scope = (
                "This table lists %s of %s recorded items: all errors, mismatches and "
                "unreadable files (up to %s), followed by the first %s successfully hashed "
                "files. Folder entries are not listed." % (
                    _format_count(listed_rows), _format_count(recorded_items),
                    _format_count(REPORT_PROBLEM_ROWS), _format_count(REPORT_SAMPLE_ROWS)))
        per_file_log_note = (
            "Hash results for the evidence source and each processed file. %s %s%s" % (
                table_scope,
                ("The complete list is saved as <strong>%s</strong>." % _escape(file_list_name))
                if file_list_name else "The complete file list could not be written.",
                "" if stats.get("verification_passes") else
                " Verification passes were turned off, so only the %s digest is shown."
                % _escape(primary_algorithm)))
        json_path = os.path.join(
            report_dir, "BLAKE3_Hash_Report_%s_%s.json" % (safe_stem, stamp)
        )

        html = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>%(evidence_name)s - Optimized BLAKE3 Hash Verification Report</title>
<style>
:root{--navy:#13293d;--navy-deep:#0c1c29;--ink:#1e2b33;--muted:#5c6b74;--line:#dde3e7;--bg:#f6f7f9;--panel:#ffffff;--accent:#2f6690;--green:#1f7a4d;--green-bg:#eaf5ee;--amber:#8a6100;--amber-bg:#fbf3df;--red:#a32020;--red-bg:#faeaea;--blue:#2f6690;--blue-bg:#eaf2f7;--sidebar-w:272px}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--ink);font-family:"Segoe UI",Arial,Helvetica,sans-serif;line-height:1.55;font-size:14px}
.skip-link{position:absolute;left:-999px;top:0;background:var(--navy);color:#fff;padding:10px 16px;z-index:200;border-radius:0 0 6px 0}
.skip-link:focus{left:0}
.layout{display:flex;align-items:flex-start;min-height:100vh}
.sidebar{width:var(--sidebar-w);flex:0 0 var(--sidebar-w);background:var(--navy-deep);color:#c7d6e0;position:sticky;top:0;height:100vh;overflow-y:auto;display:flex;flex-direction:column;border-right:1px solid #06121c}
.sidebar-header{padding:20px 20px 16px;border-bottom:1px solid rgba(255,255,255,.08)}
.brand-row{display:flex;align-items:center;gap:8px}
.brand-icon{width:42px;height:42px;flex:0 0 auto;object-fit:contain}
.brand-name{color:#fff;font-size:25px;font-weight:800;letter-spacing:.6px;text-transform:uppercase}
.sidebar-sub{color:#8fa5b3;font-size:12px;margin-left:12px}
.sidebar-meta{margin:0;padding:16px 20px;border-bottom:1px solid rgba(255,255,255,.08);font-size:12px}
.sidebar-meta>div{display:flex;justify-content:space-between;gap:10px;padding:4px 0}
.sidebar-meta dt{color:#7f97a6;flex:0 0 auto}
.sidebar-meta dd{margin:0;color:#e7eef2;text-align:right;overflow-wrap:anywhere}
.sidebar-scroll{padding:16px 12px;flex:1 1 auto}
.sidebar-label{margin:0 8px 8px;color:#7f97a6;font-size:11px;text-transform:uppercase;letter-spacing:.8px;font-weight:700}
.toc{list-style:none;margin:0;padding:0}
.toc li+li{margin-top:2px}
.toc a{display:block;padding:8px 12px;border-radius:5px;color:#c7d6e0;text-decoration:none;font-size:12.5px;border-left:2px solid transparent}
.toc a:hover{background:rgba(255,255,255,.06);color:#fff}
.toc a:focus-visible{outline:2px solid #6fb3d9;outline-offset:-2px}
.toc a.active{background:rgba(111,179,217,.14);border-left-color:#6fb3d9;color:#fff;font-weight:600}
.sidebar-footer{padding:14px 20px 20px;border-top:1px solid rgba(255,255,255,.08);display:flex;flex-direction:column;gap:8px}
.print-btn{background:transparent;border:1px solid rgba(255,255,255,.28);color:#e7eef2;padding:8px 10px;border-radius:5px;font-size:12px;cursor:pointer}
.print-btn:hover{background:rgba(255,255,255,.08)}
.print-btn:focus-visible{outline:2px solid #6fb3d9;outline-offset:1px}
.top-link{color:#8fa5b3;font-size:11px;text-decoration:none}
.top-link:hover{color:#fff;text-decoration:underline}
.nav-toggle-input{display:none}
.nav-toggle-label{display:none}
.main{flex:1 1 auto;min-width:0;max-width:1280px;margin:0 auto;padding:32px 34px 56px}
.hero{background:var(--navy);color:#fff;padding:22px 26px;border-left:4px solid var(--accent)}
.eyebrow{font-size:11px;font-weight:700;letter-spacing:1.2px;text-transform:uppercase;color:#9fc3d8}
h1{margin:6px 0 8px;font-size:24px;line-height:1.25;font-weight:700}
.hero-subtitle{margin:0;max-width:820px;color:#cfe0ea;font-size:13px}
section{margin-top:36px;scroll-margin-top:18px}
h2{color:var(--navy);font-size:17px;margin:0 0 12px;padding-bottom:8px;border-bottom:2px solid var(--line);font-weight:700}
.section-note{color:var(--muted);font-size:12.5px;margin:-4px 0 14px}
.stat-strip{display:flex;flex-wrap:wrap;border:1px solid var(--line);background:var(--panel)}
.stat{flex:1 1 200px;padding:14px 18px;border-right:1px solid var(--line);border-bottom:1px solid var(--line)}
.stat:last-child{border-right:none}
.stat-label{color:var(--muted);font-size:10.5px;text-transform:uppercase;letter-spacing:.6px;font-weight:700}
.status-line{display:flex;flex-direction:column;gap:3px;margin-top:5px}
.status-line .status-main{font-size:17px;font-weight:800;letter-spacing:.2px;color:var(--navy)}
.status-line .status-main.is-good{color:var(--green)}
.status-line .status-main.is-bad{color:var(--red)}
.status-line .status-main.is-warn{color:var(--amber)}
.status-line .status-detail{font-size:11px;font-weight:600;letter-spacing:.15px;color:var(--muted)}
table.table-kv{table-layout:fixed}
table.table-kv th{white-space:normal}
table.table-kv td{white-space:normal;overflow-wrap:anywhere}
.panel{background:var(--panel);border:1px solid var(--line);padding:0;margin-top:14px;overflow-x:auto}
.panel>table{margin-top:0}
table{width:100%%;border-collapse:collapse;background:var(--panel);font-size:12.5px}
th,td{padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top;text-align:left}
th{background:var(--navy);color:#fff;font-size:10.5px;text-transform:uppercase;letter-spacing:.4px;font-weight:600;position:sticky;top:0}
tbody tr:hover td{background:#f1f6f9}
tbody tr:nth-child(even) td{background:#fafbfc}
tbody tr:nth-child(even):hover td{background:#f1f6f9}
.kv-group th{background:#eef2f5;color:var(--navy);font-size:10.5px;letter-spacing:.6px}
.algorithm{font-weight:700;color:var(--navy)}
.role{display:block;color:var(--muted);font-size:11px;font-weight:400;margin-top:2px}
.primary-row td{background:#eef5f9!important}
.primary-row:hover td{background:#e6f0f6!important}
.badge{display:inline-block;border-radius:3px;padding:3px 8px;font-size:10.5px;font-weight:700;white-space:nowrap;letter-spacing:.2px}
.badge-green{color:var(--green);background:var(--green-bg)}
.badge-amber{color:var(--amber);background:var(--amber-bg)}
.badge-red{color:var(--red);background:var(--red-bg)}
.badge-blue{color:var(--blue);background:var(--blue-bg)}
.badge-sm{padding:1px 6px;font-size:9.5px;margin-left:6px;vertical-align:1px}
.speedup{display:inline-block;border-radius:3px;padding:3px 8px;font-size:11px;font-weight:700;white-space:nowrap;letter-spacing:.2px;background:#eef1f3;color:var(--muted)}
.speedup-win{background:var(--green-bg);color:var(--green)}
.speedup-loss{background:var(--red-bg);color:var(--red)}
.speedup-equal{background:#eef1f3;color:var(--muted)}
.legend{display:flex;flex-wrap:wrap;gap:16px;padding:10px 14px;font-size:11.5px;color:var(--muted);background:#fafbfc;border-top:1px solid var(--line)}
.legend span{display:inline-flex;align-items:center;gap:6px}
.legend i{width:9px;height:9px;border-radius:50%%;display:inline-block}
.legend .dot-green{background:var(--green)}
.legend .dot-gray{background:#9aa7ae}
.legend .dot-red{background:var(--red)}
.num{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}
.two-col{display:flex;flex-wrap:wrap;gap:14px}
.two-col>.panel{flex:1 1 320px}
.panel-title{margin:0;padding:10px 12px;font-size:12px;font-weight:700;color:var(--navy);border-bottom:1px solid var(--line);background:#fafbfc}
.item-name{font-weight:600;color:var(--navy);overflow-wrap:anywhere}
.item-kind{display:block;color:var(--muted);font-size:11px;margin-top:2px}
.item-reason{display:block;color:var(--muted);font-size:11px;margin-top:4px}
.item-error{display:block;color:var(--red);font-size:11px;margin-top:4px;font-family:Consolas,"Courier New",monospace;overflow-wrap:anywhere}
table.log tbody.item td{background:var(--panel);border-bottom:none}
table.log tbody.item tr.dg-row td{padding-top:2px;padding-bottom:12px;border-bottom:1px solid var(--line);font-style:normal;text-align:left;color:inherit}
table.log tbody.item:nth-of-type(even) td{background:#fafbfc}
table.log tbody.item:hover td{background:#f1f6f9}
table.log tbody.item.evidence td{background:#eef5f9}
table.log tbody.item.evidence tr.dg-row td{border-bottom:2px solid #c9dbe6}
.dg{display:flex;align-items:baseline;gap:8px;padding:1px 0}
.dg+.dg{margin-top:3px}
.dg-k{flex:0 0 70px;color:var(--muted);font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.4px}
.dg code{font-family:Consolas,"Courier New",monospace;font-size:11px;color:#33474f;overflow-wrap:anywhere}
.dg .badge{flex:0 0 auto}
.dg-main code{color:var(--navy);font-weight:600}
.footer{margin-top:40px;padding-top:16px;border-top:1px solid var(--line);color:var(--muted);font-size:11px}
td[colspan]{color:var(--muted);font-style:italic;text-align:center;padding:18px}
@media(max-width:960px){
.sidebar{position:fixed;left:0;top:0;transform:translateX(-100%%);z-index:150;box-shadow:2px 0 18px rgba(0,0,0,.25);transition:transform .18s ease}
.nav-toggle-input:checked~.sidebar{transform:translateX(0)}
.nav-toggle-label{display:flex;position:fixed;top:14px;left:14px;z-index:160;width:38px;height:38px;background:var(--navy);border-radius:5px;flex-direction:column;justify-content:center;align-items:center;gap:4px;cursor:pointer}
.nav-toggle-label span{width:18px;height:2px;background:#fff;display:block}
.main{padding:70px 20px 40px;max-width:none}
.stat{flex:1 1 45%%}
}
@media(max-width:600px){
.stat{flex:1 1 100%%}
h1{font-size:20px}
.hero{padding:18px}
}
@media print{
.sidebar,.nav-toggle-label,.skip-link{display:none}
.layout{display:block}
.main{max-width:none;padding:0;margin:0}
body{background:#fff}
section{margin-top:22px}
.panel{overflow-x:visible}
th{position:static}
}
</style></head><body>
<a class="skip-link" href="#main-content">Skip to report content</a>
<div class="layout">
<input type="checkbox" id="nav-toggle" class="nav-toggle-input">
<label for="nav-toggle" class="nav-toggle-label" aria-label="Toggle contents menu"><span></span><span></span><span></span></label>
<nav class="sidebar" aria-label="Report contents">
<div class="sidebar-header">
<div class="brand-row">
<img class="brand-icon" src="autopsy-logo.png" alt="Autopsy logo">
<span class="brand-name">Autopsy</span>
</div>
<div class="sidebar-sub">BLAKE3 Hash Report</div></div>
<dl class="sidebar-meta">
<div><dt>Case</dt><dd>%(case_name)s</dd></div>
<div><dt>Examiner</dt><dd>%(examiner)s</dd></div>
<div><dt>Evidence</dt><dd>%(evidence_name)s</dd></div>
<div><dt>Generated</dt><dd>%(generated)s</dd></div>
</dl>
<div class="sidebar-scroll">
<p class="sidebar-label">Contents</p>
<ol class="toc">
<li><a href="#summary">Summary</a></li>
<li><a href="#integrity">Integrity Checks</a></li>
<li><a href="#speed">Speed Comparison</a></li>
<li><a href="#files-overview">Files Overview</a></li>
<li><a href="#per-file-log">Full Per-File Log</a></li>
<li><a href="#run-details">Run Details</a></li>
</ol>
</div>
<div class="sidebar-footer"><button type="button" class="print-btn" onclick="window.print()">Print / Save as PDF</button><a class="top-link" href="#top">Back to top &uarr;</a></div>
</nav>
<main class="main" id="main-content"><a id="top"></a>
<header class="hero"><div class="eyebrow">Autopsy Ingest Report</div><h1>Optimized BLAKE3 Hash Verification Report</h1><p class="hero-subtitle">Hash values, integrity verification and performance measurements for all items processed during this ingest job.</p></header>

<section id="summary"><h2>Summary</h2>
<div class="stat-strip">
<div class="stat"><div class="stat-label">Evidence Status</div><div class="status-line"><span class="status-main %(evidence_status_class)s">%(evidence_status)s</span><span class="status-detail">%(evidence_status_detail)s</span></div></div>
<div class="stat"><div class="stat-label">Disk Image Size</div><div class="status-line"><span class="status-main">%(image_size_main)s</span><span class="status-detail">%(image_size_detail)s</span></div></div>
<div class="stat"><div class="stat-label">Files Hashed</div><div class="status-line"><span class="status-main">%(hashed_items)s</span><span class="status-detail">%(hashed_items_detail)s</span></div></div>
<div class="stat"><div class="stat-label">Hashing Speed</div><div class="status-line"><span class="status-main">%(hashing_speed_main)s</span><span class="status-detail">%(hashing_speed_detail)s</span></div></div>
</div>
</section>

<section id="integrity"><h2>Integrity Checks</h2><p class="section-note">Verification controls applied during ingest. All checks must pass for the reported digests to be considered reliable.</p>
<div class="panel"><table><thead><tr><th style="width:26%%">Check</th><th style="width:16%%">Result</th><th>What it confirms</th></tr></thead><tbody>
<tr><td><strong>Engine self-test</strong></td><td><span class="badge %(self_test_badge)s">%(self_test_main)s</span><span class="role">%(self_test_detail)s</span></td><td>The hashing engine reproduced the official BLAKE3 test vectors before any evidence was processed, confirming a correct implementation.</td></tr>
<tr><td><strong>Standard BLAKE3 cross-check</strong></td><td><span class="badge %(baseline_badge)s">%(baseline_main)s</span><span class="role">%(baseline_detail)s</span></td><td>Each file was independently re-hashed with a standard single-threaded BLAKE3 implementation. The optimized and standard digests must be identical; any difference is recorded as an error.</td></tr>
</tbody></table></div>
</section>

<section id="speed"><h2>Speed Comparison</h2><p class="section-note">%(speed_comparison_note)s</p>
<div class="panel"><table><thead><tr><th>Algorithm</th><th class="num">Files</th><th class="num">Total Time</th><th class="num">Throughput</th><th class="num">Avg CPU</th><th class="num">Peak Memory</th><th>Result</th></tr></thead><tbody>
%(comparison_rows)s
</tbody></table><div class="legend"><span><i class="dot-green"></i>%(primary_name)s faster</span><span><i class="dot-gray"></i>Equivalent</span><span><i class="dot-red"></i>Other algorithm faster</span></div></div>
</section>

<section id="files-overview"><h2>Files Overview</h2><p class="section-note">Breakdown of hashed evidence by category, and any files that were skipped.</p>
<div class="two-col">
<div class="panel"><p class="panel-title">Evidence Categories</p><table><thead><tr><th>Category</th><th class="num">Successfully Hashed</th></tr></thead><tbody>
%(category_rows)s
</tbody></table></div>
<div class="panel"><p class="panel-title">Files Skipped</p><table><thead><tr><th>Reason</th><th class="num">Count</th></tr></thead><tbody>
%(skip_rows)s
</tbody></table></div>
</div>
</section>

<section id="per-file-log"><h2>Full Per-File Log</h2><p class="section-note">%(per_file_log_note)s</p>
<div class="panel"><table class="log"><thead><tr><th>Item</th><th class="num">Size</th><th class="num">Time</th><th class="num">Throughput</th><th class="num">CPU</th><th class="num">Peak Memory</th><th>Status</th></tr></thead>
%(detail_rows)s
</table></div>
</section>

<section id="run-details"><h2>Run Details</h2><p class="section-note">Technical settings and quality measures for this run, recorded for reproducibility.</p>
<div class="panel"><table class="table-kv"><colgroup><col style="width:32%%"><col></colgroup><tbody>
<tr class="kv-group"><th colspan="2">Configuration</th></tr>
<tr><th>Configuration</th><td>%(configuration_name)s</td></tr>
<tr><th>Processing method</th><td>%(configuration_description)s</td></tr>
<tr><th>Buffer size check</th><td>%(buffer_check_text)s</td></tr>
<tr><th>CPU instruction set / hashing threads</th><td>%(engine_text)s</td></tr>
<tr><th>Autopsy ingest threads</th><td>%(ingest_threads)s</td></tr>
<tr><th>Verification passes</th><td>%(verification_text)s</td></tr>
<tr><th>Evidence source read</th><td>%(evidence_read_text)s</td></tr>
<tr class="kv-group"><th colspan="2">Run Quality</th></tr>
<tr><th>Readable files in the data source</th><td>%(readable_files)s</td></tr>
<tr><th>Report completeness</th><td>%(completeness)s</td></tr>
<tr><th>Digest agreement with standard BLAKE3</th><td>%(agreement)s</td></tr>
<tr><th>Average CPU utilization (files)</th><td>%(average_cpu)s</td></tr>
<tr><th>Autopsy stored MD5 comparison</th><td>%(autopsy_md5_summary)s</td></tr>
<tr><th>Autopsy stored SHA-256 comparison</th><td>%(autopsy_sha256_summary)s</td></tr>
<tr class="kv-group"><th colspan="2">Output</th></tr>
<tr><th>Full per-file hash list</th><td>%(file_list_name)s</td></tr>
</tbody></table></div>
</section>
<div class="footer">This report documents hash values, integrity verification and performance measurements recorded during Autopsy ingest.</div>
</main>
</div>
<script>
(function () {
  var sections = Array.prototype.slice.call(document.querySelectorAll('main section[id]'));
  var links = Array.prototype.slice.call(document.querySelectorAll('.toc a'));
  function setActive() {
    var pos = window.scrollY + 130;
    var current = sections.length ? sections[0].id : null;
    for (var i = 0; i < sections.length; i++) {
      if (sections[i].offsetTop <= pos) { current = sections[i].id; }
    }
    for (var j = 0; j < links.length; j++) {
      var isActive = current && links[j].getAttribute('href') === '#' + current;
      links[j].classList.toggle('active', !!isActive);
    }
  }
  window.addEventListener('scroll', setActive, { passive: true });
  window.addEventListener('resize', setActive);
  setActive();
  var toggle = document.getElementById('nav-toggle');
  if (toggle) {
    links.forEach(function (a) {
      a.addEventListener('click', function () { toggle.checked = false; });
    });
  }
})();
</script>
</body></html>""" % {
            "evidence_name": _escape(evidence_name),
            "case_name": _escape(case_name),
            "examiner": _escape(examiner),
            "generated": _escape(generated),
            "evidence_status": _escape(evidence_status),
            "evidence_status_class": evidence_status_class,
            "evidence_status_detail": _escape(evidence_status_detail),
            "hashed_items": _format_count(hashed_items),
            "hashed_items_detail": hashed_items_detail,
            "image_size_main": _escape(image_size_main),
            "image_size_detail": image_size_detail,
            "result_main": result_main,
            "result_class": result_class,
            "result_detail": _escape(result_detail),
            "success_count": _format_count(success_count),
            "error_count": _format_count(error_count),
            "skipped_count": _format_count(skipped_count),
            "hashing_speed_main": _escape(hashing_speed_main),
            "hashing_speed_detail": _escape(hashing_speed_detail),
            "self_test_main": self_test_main,
            "self_test_badge": self_test_badge,
            "self_test_detail": _escape(self_test_detail),
            "baseline_main": baseline_main,
            "baseline_badge": baseline_badge,
            "baseline_detail": baseline_detail,
            "warmup_main": warmup_main,
            "warmup_badge": warmup_badge,
            "warmup_detail": _escape(warmup_detail),
            "speed_comparison_note": speed_comparison_note,
            "comparison_rows": "".join(comparison_rows),
            "primary_name": _escape(primary_name),
            "category_rows": "\n".join(category_rows),
            "skip_rows": "\n".join(skip_rows),
            "per_file_log_note": per_file_log_note,
            "detail_rows": "\n".join(detail_rows) if detail_rows else
                           "<tbody><tr><td colspan='7'>No items recorded.</td></tr></tbody>",
            "configuration_name": _escape(_configuration_name(code)),
            "configuration_description": _escape(_configuration_description(code)),
            "buffer_check_text": _escape(buffer_check_text),
            "engine_text": engine_text,
            "ingest_threads": _escape(stats.get("ingest_threads", "") or "Unknown"),
            "verification_text": _escape(verification_text),
            "evidence_read_text": _escape(
                evidence.get("evidence_read")
                or "Not recorded (%s)" % stats.get("direct_evidence_read", "no evidence pass")),
            "readable_files": readable_text,
            "completeness": _escape(completeness_text),
            "agreement": _escape(agreement_text),
            "average_cpu": ("%.2f %%" % average_cpu) if average_cpu is not None else "N/A",
            "autopsy_md5_summary": _autopsy_summary("md5"),
            "autopsy_sha256_summary": _autopsy_summary("sha256"),
            "file_list_name": _escape(file_list_name or "Not written"),
        }

        stats["optimized_job_totals"] = optimized_totals
        stats["baseline_blake3_job_totals"] = baseline_totals
        stats["sha256_job_totals"] = sha256_totals
        stats["md5_job_totals"] = md5_totals

        output = open(html_path, "wb")
        try:
            output.write(html)
        finally:
            output.close()
        audit = open(json_path, "w")
        try:
            audit.write(json.dumps(_audit_stats(stats), indent=2, sort_keys=True))
        finally:
            audit.close()

        try:
            Case.getCurrentCase().addReport(
                JFile(html_path), MODULE_NAME, "BLAKE3 Hash Report - " + evidence_name
            )
        except _CATCHABLE as exc:
            IngestServices.getInstance().postMessage(
                IngestMessage.createMessage(
                    IngestMessage.MessageType.WARNING,
                    MODULE_NAME,
                    "Report was written but could not be registered in Autopsy: " + str(exc),
                )
            )
        IngestServices.getInstance().postMessage(
            IngestMessage.createMessage(
                IngestMessage.MessageType.INFO,
                MODULE_NAME,
                "BLAKE3 HTML and JSON reports saved: " + html_path,
            )
        )
        _show_report_popup(html_path)
        return html_path
    except _CATCHABLE as exc:
        trace_text = traceback.format_exc()
        try:
            print("BLAKE3 styled report generation failed:\n" + trace_text)
        except _CATCHABLE:
            pass
        try:
            IngestServices.getInstance().postMessage(
                IngestMessage.createMessage(
                    IngestMessage.MessageType.ERROR,
                    MODULE_NAME,
                    "Failed to generate styled BLAKE3 report: " + str(exc)
                    + " -- full traceback written to the Autopsy log. "
                    "Falling back to the minimal report.",
                )
            )
        except _CATCHABLE:
            pass
        try:
            return _generate_report_minimal(job_id)
        except _CATCHABLE as fallback_exc:
            try:
                IngestServices.getInstance().postMessage(
                    IngestMessage.createMessage(
                        IngestMessage.MessageType.ERROR,
                        MODULE_NAME,
                        "Minimal fallback report also failed: " + str(fallback_exc),
                    )
                )
            except _CATCHABLE:
                pass
            return None
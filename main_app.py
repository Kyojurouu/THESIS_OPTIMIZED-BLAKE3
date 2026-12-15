"""Optimized BLAKE3 Forensic Toolkit — standalone application.

The standalone form of the optimized BLAKE3 engine, before its integration into
Autopsy. Four pages, reached from the top bar:

Hash files    hash evidence files, folders and disk images with the engine
Correctness   published test vectors, agreement with baseline BLAKE3 and the
              collision, avalanche, distribution and deterministic-output tests
Performance   run the configuration benchmark on this computer, or analyze the
              trial results recorded by the Autopsy module
About         the three techniques, this computer, and the formulas

All computation lives in the ``dev`` package; this file is presentation only.
Plain Tkinter with a small design system (colour tokens, panels, verdict band,
tables) that adapts to the window size and the display scaling, with a light
and a dark theme.
"""
from __future__ import annotations

import csv
import faulthandler
import html
import json
import multiprocessing
import os
import queue
import random
import re
import signal
import subprocess
import sys
import threading
import time
import tkinter as tk
import traceback
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from tkinter import font as tkfont
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

_ROOT = Path(__file__).resolve().parent
_MODULE_DIR = _ROOT / "dev"
if str(_MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(_MODULE_DIR))

from benchmark_blake3 import (                                    # noqa: E402
    analyze_autopsy_trials,
    export_report,
    planned_read_bytes,
    read_autopsy_file_lists,
    read_autopsy_trials,
    run_configuration_trials,
)
from blake3_validation import run_validation                       # noqa: E402
try:                                                              # noqa: E402
    from blake3_validation import LIMITATIONS
except ImportError:   # older or edited copy of blake3_validation.py: use the standard wording
    LIMITATIONS = ("The checks confirm that the optimized engine produces standard BLAKE3 digests "
                   "(published test vectors and agreement with baseline BLAKE3) and preserves the "
                   "expected hash behavior (no collisions, avalanche effect close to 50 %, uniform "
                   "byte distribution, deterministic output). They are not a cryptographic audit "
                   "of BLAKE3 itself.")
from dataset_tool import SIZE_TIERS, format_size, size_tier       # noqa: E402
import disk_image                                                 # noqa: E402
import optimized_blake3 as _engine                                # noqa: E402
from optimized_blake3 import (                                    # noqa: E402
    BATCH_WINDOW,
    MIB,
    SMALL_FILE_LIMIT,
    TOOL_NAME,
    TOOL_SHORT_NAME,
    TOOL_SUBTITLE,
    OperationCancelled,
    available_memory_bytes,
    detected_simd_tier,
    physical_cpu_count,
    system_summary,
    write_hash_report,
)

RESULTS_DIR = _ROOT / "results"
SETTINGS_PATH = Path.home() / ".optimized_blake3_toolkit.json"
TRIALS_DEFAULT_DIR = Path.home() / "BLAKE3_Trials"
FULL_TRIALS = 30
QUICK_TRIALS = 5
DISPLAY_LIMIT = 5000      # rows shown in the hash table; every file is still hashed and saved
FILE_LIST_LIMIT = 2000    # rows shown in the benchmark's full file list

# ─────────────────────────────────────────────────────────────────────────────
# Design tokens
# ─────────────────────────────────────────────────────────────────────────────
# Every colour comes from a token. Values are unique within a palette, because
# switching theme recolours widgets by mapping each old value to the new value
# of the same token.

THEMES: Dict[str, Dict[str, str]] = {
    "light": {
        "ink": "#15232d", "text": "#24333d", "soft": "#4b5b65", "muted": "#71808a",
        "faint": "#9aa6ae", "paper": "#eef1f0", "panel": "#ffffff", "well": "#f6f8f7",
        "rule": "#dde3e1", "rule2": "#ebefed", "select": "#e4eef5", "hover": "#f2f5f4",
        "seal": "#1f5f8b", "seal_hover": "#1a5179", "seal_bar": "#2b77ab", "on_seal": "#fdfefe",
        "ok": "#2e7d4f", "ok_soft": "#e5f2ea", "bad": "#b3261e", "bad_soft": "#f9e8e6",
        "warn": "#94660a", "warn_soft": "#f8efda", "ref_bar": "#c3ccd0", "grid": "#e3e8e6",
        "track": "#e1e7e4", "field": "#fcfdfd", "field_line": "#cdd5d9",
        "top": "#14222c", "top_text": "#b5c5cf", "top_sub": "#93a9b7", "top_on": "#7fb8de",
        "top_line": "#3b5160", "top_title": "#fefefe",
    },
    "dark": {
        "ink": "#e8eef1", "text": "#d5dee3", "soft": "#b0bec6", "muted": "#8a99a2",
        "faint": "#67767f", "paper": "#0f171d", "panel": "#16212a", "well": "#1b2731",
        "rule": "#26343f", "rule2": "#1f2c36", "select": "#1e3a50", "hover": "#1d2a34",
        "seal": "#3d8cc4", "seal_hover": "#59a2d6", "seal_bar": "#4b97cc", "on_seal": "#ffffff",
        "ok": "#4fb27a", "ok_soft": "#173226", "bad": "#e36a60", "bad_soft": "#3a1d1b",
        "warn": "#d6a640", "warn_soft": "#352a12", "ref_bar": "#4a5861", "grid": "#23313b",
        "track": "#22303a", "field": "#121c24", "field_line": "#33434f",
        "top": "#0a1218", "top_text": "#a7b9c4", "top_sub": "#73899a", "top_on": "#7fb8df",
        "top_line": "#2b3d4a", "top_title": "#f4f8fa",
    },
}
for _name, _palette in THEMES.items():
    assert len({v.lower() for v in _palette.values()}) == len(_palette), _name
assert THEMES["light"].keys() == THEMES["dark"].keys()

P: Dict[str, str] = dict(THEMES["light"])      # active palette (mutated on theme switch)
F: Dict[str, Tuple] = {}                        # fonts, filled by setup_fonts()
SCALE = 1.0                                     # display scaling, set by setup_scaling()

_TREES: List["DataTable"] = []
_CANVASES: List[Any] = []

CONFIG_NAMES = {
    "C0": "Standard BLAKE3", "C1": "Buffer sizing only", "C2": "Batching only",
    "C3": "Threading only", "C4": "Optimized BLAKE3", "R1": "MD5", "R2": "SHA-256",
}
CONFIG_ORDER = ("C0", "C1", "C2", "C3", "C4", "R1", "R2")
LIMIT_TEXT = ("%d MiB" % (SMALL_FILE_LIMIT // MIB) if SMALL_FILE_LIMIT % MIB == 0
              else format_size(SMALL_FILE_LIMIT))
CONFIG_TRAITS = {   # (input buffer, small-file batching, threads)
    "C0": ("Fixed 1 MiB", "No", "One"),
    "C1": ("Adaptive, 64 KiB to 16 MiB", "No", "One"),
    "C2": ("Fixed 1 MiB", "Files under %s, up to %d per request" % (LIMIT_TEXT, BATCH_WINDOW), "One"),
    "C3": ("Fixed 1 MiB", "No", "All physical cores from %s" % LIMIT_TEXT),
    "C4": ("Adaptive, 64 KiB to 16 MiB", "Files under %s, up to %d per request" % (LIMIT_TEXT, BATCH_WINDOW),
           "All physical cores from %s" % LIMIT_TEXT),
    "R1": ("Fixed 1 MiB", "No", "Not applicable"),
    "R2": ("Fixed 1 MiB", "No", "Not applicable"),
}
SIZE_RANGE_NAMES = ("Under 512 KiB", "512 KiB to 4 MiB", "4 MiB to 32 MiB",
                    "32 MiB to 128 MiB", "128 MiB to 1 GiB", "1 GiB or larger")
SIZE_RANGE_BY_TIER = {tier[0]: name for tier, name in zip(SIZE_TIERS, SIZE_RANGE_NAMES)}
TIER_TECHNIQUE = ("Batching, 64 KiB buffer", "Batching, 256 KiB buffer", "Batching, 512 KiB buffer",
                  "Threading, 2 MiB buffer", "Threading, 8 MiB buffer", "Threading, 16 MiB buffer")
TERM_HINTS = {
    "ci": "95 % confidence interval of the mean execution time.",
    "cv": "Coefficient of variation: how much the time varied between trials. Below 10 % is stable.",
    "normality": "Shapiro–Wilk test on the paired differences. p ≥ 0.05 means they are normally distributed.",
    "p": "p-value after Holm correction for the comparisons with Standard BLAKE3.",
    "effect": "Cohen's dz: the size of the difference. 0.8 or more is a large effect.",
    "portion": "Share of the work that ran in parallel, estimated from the observed speedup.",
}


# ─────────────────────────────────────────────────────────────────────────────
# Settings, scaling and fonts
# ─────────────────────────────────────────────────────────────────────────────

def load_settings() -> Dict[str, Any]:
    try:
        return json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_settings(settings: Dict[str, Any]) -> None:
    try:
        SETTINGS_PATH.write_text(json.dumps(settings), encoding="utf-8")
    except Exception:
        pass


def _worker_ignores_interrupt() -> None:
    """Worker processes leave Ctrl+C to the application, which shuts the pool down."""
    try:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
    except (ValueError, OSError):
        pass


# ─────────────────────────────────────────────────────────────────────────────
# Timing environment
# ─────────────────────────────────────────────────────────────────────────────
# Large files are hashed by the threading path, whose times swing with CPU clock
# changes, Windows power throttling and contention with the window's own thread.
# The benchmark therefore runs in its own process, kept awake and exempt from
# power throttling, while the window only shows its progress.

def keep_system_awake(on: bool) -> None:
    """Stop Windows from sleeping mid-run (applies to the calling thread)."""
    if os.name != "nt":
        return
    try:
        import ctypes
        es_continuous, es_system_required = 0x80000000, 0x00000001
        ctypes.windll.kernel32.SetThreadExecutionState(es_continuous | (es_system_required if on else 0))
    except Exception:
        pass


def disable_power_throttling() -> bool:
    """Opt this process out of Windows 10/11 power throttling (EcoQoS).

    A process with no visible window is often moved to efficiency mode, which lowers
    its clock speed at unpredictable moments: the main source of trial-to-trial
    variation for long, multithreaded passes over large files.
    """
    if os.name != "nt":
        return False
    try:
        import ctypes
        from ctypes import wintypes

        class PowerThrottlingState(ctypes.Structure):
            _fields_ = [("Version", wintypes.ULONG), ("ControlMask", wintypes.ULONG),
                        ("StateMask", wintypes.ULONG)]

        kernel32 = ctypes.windll.kernel32
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        kernel32.SetProcessInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                                   wintypes.DWORD]
        kernel32.SetProcessInformation.restype = wintypes.BOOL
        # Version 1, control EXECUTION_SPEED (0x1), state 0 = never throttle.
        state = PowerThrottlingState(1, 0x1, 0)
        process_power_throttling = 4
        return bool(kernel32.SetProcessInformation(kernel32.GetCurrentProcess(), process_power_throttling,
                                                   ctypes.byref(state), ctypes.sizeof(state)))
    except Exception:
        return False


def power_problems() -> List[str]:
    """Battery and battery-saver warnings (Windows); both make timings drift."""
    if os.name != "nt":
        return []
    try:
        import ctypes

        class SystemPowerStatus(ctypes.Structure):
            _fields_ = [("ACLineStatus", ctypes.c_ubyte), ("BatteryFlag", ctypes.c_ubyte),
                        ("BatteryLifePercent", ctypes.c_ubyte), ("SystemStatusFlag", ctypes.c_ubyte),
                        ("BatteryLifeTime", ctypes.c_ulong), ("BatteryFullLifeTime", ctypes.c_ulong)]

        status = SystemPowerStatus()
        if not ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(status)):
            return []
    except Exception:
        return []
    problems = []
    if status.ACLineStatus == 0:
        problems.append("The computer is running on battery. Windows lowers the CPU speed on battery, most of "
                        "all during long multithreaded passes over large files. Plug in the charger.")
    if status.SystemStatusFlag == 1:
        problems.append("Battery saver is on, which caps the CPU speed. Turn it off before running.")
    return problems


def prepare_timing_process() -> None:
    """Settings for the process that measures: no Ctrl+C, no sleep, no power throttling.

    The priority class stays Normal on purpose: worker processes started by the engine
    for batching run at Normal, so raising only this process would favour the
    configurations that do not batch.
    """
    _worker_ignores_interrupt()
    keep_system_awake(True)
    disable_power_throttling()


def _send(events, item: tuple) -> None:
    try:
        events.put(item)
    except Exception:
        pass


def benchmark_process_main(files, codes, trials, warmups, stem, results_dir, summaries, events, cancel) -> None:
    """Entry point of the separate benchmark process (spawned, so it starts clean)."""
    import pickle
    prepare_timing_process()
    time.sleep(SETTLE_SECONDS)          # let the file dialog, pool shutdown and redraws finish
    last = [0.0]

    def progress(message: str, fraction: float) -> None:
        now = time.perf_counter()
        if now - last[0] >= 0.15 or fraction >= 1.0:     # few messages, so reporting costs nothing
            last[0] = now
            _send(events, ("progress", message, fraction))

    try:
        report = run_configuration_trials(files, configurations=codes, trials=trials, warmups=warmups,
                                          progress=progress, cancel=cancel)
        report["disk_images"] = summaries
        report["timing_environment"] = {"separate_process": True, "warmups": warmups,
                                        "power_throttling_disabled": os.name == "nt"}
        report["exports"] = export_report(report, Path(results_dir), stem)
        try:
            pickle.dumps(report)
        except Exception:
            report = json.loads(json.dumps(report, default=str))
        _send(events, ("done", report))
    except OperationCancelled:
        _send(events, ("cancelled",))
    except BaseException as exc:      # noqa: BLE001 - every failure must reach the window
        _send(events, ("error", str(exc) or exc.__class__.__name__, traceback.format_exc()))
    finally:
        keep_system_awake(False)


# Turbo boost raises the clock while the CPU is cool and lowers it as it heats, so on a
# laptop the same pass gets slower over a run. Capping the maximum processor state at
# 99 % turns turbo boost off (Intel and AMD) and keeps the clock steady for every trial.
STEADY_CPU_STATE = 99


def _powercfg(*args: str):
    return subprocess.run(["powercfg"] + list(args), capture_output=True, text=True, timeout=20,
                          creationflags=0x08000000 if os.name == "nt" else 0)   # no console window


def read_cpu_max_state() -> Optional[Tuple[int, int]]:
    """(plugged in, on battery) maximum processor state of the active power plan, in %."""
    if os.name != "nt":
        return None
    try:
        output = _powercfg("/query", "SCHEME_CURRENT", "SUB_PROCESSOR", "PROCTHROTTLEMAX").stdout
    except Exception:
        return None
    values = re.findall(r"0x([0-9a-fA-F]{8})", output)    # the last two are the current AC and DC values
    if len(values) < 2:
        return None
    return int(values[-2], 16), int(values[-1], 16)


def set_cpu_max_state(ac: int, dc: int) -> bool:
    try:
        results = [_powercfg("/setacvalueindex", "SCHEME_CURRENT", "SUB_PROCESSOR", "PROCTHROTTLEMAX", str(ac)),
                   _powercfg("/setdcvalueindex", "SCHEME_CURRENT", "SUB_PROCESSOR", "PROCTHROTTLEMAX", str(dc)),
                   _powercfg("/setactive", "SCHEME_CURRENT")]
        return all(r.returncode == 0 for r in results)
    except Exception:
        return False


class SteadyClock:
    """Turns turbo boost off for one benchmark run and always puts the old setting back.

    The old value is kept in the settings file until it is restored, so a crash or a
    forced close is undone the next time the application starts.
    """

    KEY = "cpu_max_state_restore"

    def __init__(self, settings: Dict[str, Any]):
        self.settings = settings
        self.engaged = False

    def restore_leftover(self) -> None:
        saved = self.settings.get(self.KEY)
        if saved and set_cpu_max_state(int(saved[0]), int(saved[1])):
            self.settings.pop(self.KEY, None)
            save_settings(self.settings)

    def engage(self) -> str:
        """'on', 'already' (the plan already caps the clock), or 'failed'."""
        current = read_cpu_max_state()
        if current is None:
            return "failed"
        if max(current) <= STEADY_CPU_STATE:
            return "already"
        self.settings[self.KEY] = list(current)
        save_settings(self.settings)
        if set_cpu_max_state(min(current[0], STEADY_CPU_STATE), min(current[1], STEADY_CPU_STATE)):
            self.engaged = True
            return "on"
        self.settings.pop(self.KEY, None)
        save_settings(self.settings)
        return "failed"

    def release(self) -> None:
        if self.engaged:
            self.engaged = False
            self.restore_leftover()


def warmups_for(sizes: Sequence[int], configurations: int) -> int:
    """Enough untimed rounds to bring the CPU, file cache and engine to a steady state.

    Aims for about 20 seconds of warm-up (estimated at 800 MiB/s), at least one round, or
    two with large files, and at most six.
    """
    if not sizes:
        return WARMUPS_SMALL
    base = WARMUPS_LARGE if any(s >= SMALL_FILE_LIMIT for s in sizes) else WARMUPS_SMALL
    round_seconds = sum(sizes) * max(1, configurations) / (800 * MIB)
    needed = int(-(-WARMUP_TARGET_SECONDS // max(round_seconds, 0.1)))
    return max(base, min(WARMUPS_MAX, needed))


WARMUP_TARGET_SECONDS = 20
WARMUPS_MAX = 6
SETTLE_SECONDS = 3                       # idle pause before the first pass, after the window's own work
MIN_BENCHMARK_BYTES = 256 * MIB         # below this a pass lasts only tens of milliseconds
WARMUPS_SMALL = 1                        # untimed passes before the trials
WARMUPS_LARGE = 2                        # large files: one more, so the file cache and clocks settle
TEST_SMALL_COUNT = 600                   # 1 KiB – 4 MiB, log-uniform: about 300 MiB
TEST_SMALL_BYTES = 300 * MIB
TEST_LARGE_SIZES = (48 * MIB, 96 * MIB, 192 * MIB, 384 * MIB)
TEST_SET_BYTES = 1024 * MIB


SAMPLE_LIMIT = 2 * 1024 ** 3   # largest sample used to time the algorithms when the data cannot stay in memory


def pick_sample(records: Sequence[Dict[str, Any]], budget: int, seed: int = 20261208) -> List[Dict[str, Any]]:
    """A reproducible random mix of small and large files whose total fits the budget."""
    rng = random.Random(seed)
    pool = [r for r in records if 0 < r.get("size_bytes", 0) <= budget // 2]
    rng.shuffle(pool)
    chosen: List[Dict[str, Any]] = []
    total = 0
    large = [r for r in pool if r["size_bytes"] >= SMALL_FILE_LIMIT]
    for record in large[:2]:                              # up to two large files, so threading is timed
        if total + record["size_bytes"] <= budget * 3 // 4:
            chosen.append(record)
            total += record["size_bytes"]
    picked = {id(r) for r in chosen}
    for record in pool:
        if id(record) not in picked and record["size_bytes"] < SMALL_FILE_LIMIT \
                and total + record["size_bytes"] <= budget:
            chosen.append(record)
            total += record["size_bytes"]
    return chosen


def time_on_sample(report: Dict[str, Any], extras: Sequence[str], pool=None, progress=None, cancel=None
                   ) -> Optional[Dict[str, Any]]:
    """When the files cannot stay in memory, time every algorithm on a sample that can.

    The sample goes through the same code as the full run: the engine for selected files, or the
    engine session over the disk image for files inside one. Each pass follows an untimed read.
    """
    timing = algorithm_timing(report)
    if not extras or not timing or not timing["drive_bound"]:
        return None
    free = available_memory_bytes() or 4 * 1024 ** 3
    budget = max(32 * MIB, min(SAMPLE_LIMIT, free // 4))
    if timing["inside"]:
        records = [r for r in report["files"] if r.get("inside_image") and r["status"] == "ok"]
    else:
        records = [r for r in report["files"] if not r.get("inside_image") and r["status"] == "ok"]
    chosen = pick_sample(records, budget)
    if sum(r["size_bytes"] for r in chosen) < 16 * MIB:
        return None
    seconds: Dict[str, float] = {}

    def add(table: Dict[str, float]):
        for key, value in table.items():
            seconds[key] = round(seconds.get(key, 0.0) + value, 4)

    if timing["inside"]:
        by_image: Dict[str, List[str]] = {}
        for record in chosen:
            by_image.setdefault(record["inside_image"], []).append(record["path"])
        for number, (image, paths) in enumerate(by_image.items()):
            if cancel is not None and cancel.is_set():
                raise OperationCancelled("cancelled")
            result = disk_image.hash_image_contents(
                image, extra_algorithms=extras, only=paths, cancel=cancel,
                progress=(lambda m, f, n=number: progress("Timing each algorithm on a sample: " + m,
                                                          (n + f) / len(by_image))) if progress else None)
            add(result.get("algorithm_seconds") or {})
    else:
        paths = [r["path"] for r in chosen]
        for path in paths:                       # untimed read, so every pass starts from memory
            if cancel is not None and cancel.is_set():
                raise OperationCancelled("cancelled")
            try:
                with open(path, "rb", buffering=0) as source:
                    while source.read(8 * MIB):
                        pass
            except OSError:
                pass
        result = _engine.hash_paths(paths, extra_algorithms=extras, pool=pool, cancel=cancel,
                                    progress=(lambda m, f: progress("Timing each algorithm on a sample: " + m, f))
                                    if progress else None)
        add(result.get("algorithm_seconds") or {})
    return {"seconds": seconds, "files": len(chosen), "bytes": sum(r["size_bytes"] for r in chosen),
            "inside": timing["inside"], "full_files": timing["files"], "full_bytes": timing["bytes"]}


ALGORITHM_KEYS = ("blake3", "blake3_standard", "sha256", "md5")


def algorithm_total(report: Dict[str, Any]) -> Optional[Tuple[float, bool]]:
    """(seconds, timed on a sample) summed over every algorithm pass in the Time by algorithm table.

    Used for the "total time, all passes" figure, so it equals the sum of the table's times.
    None when the table is not shown.
    """
    timing = algorithm_timing(report)
    if not timing:
        return None
    seconds = timing["seconds"]
    return sum(seconds[k] for k in ALGORITHM_KEYS if k in seconds), bool(timing.get("sample"))


def algorithm_timing(report: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Which timed passes the Time by algorithm table shows.

    With disk images, the files inside them (as Autopsy hashes a data source); otherwise the
    selected files. None when only one algorithm was run.
    """
    timed = set(report["timed_paths"]) if report.get("timed_paths") is not None else None
    inside = report.get("image_algorithm_seconds") or {}
    if len(inside) >= 2:
        files = [r for r in report["files"] if r.get("inside_image") and r["status"] == "ok"
                 and (timed is None or r["inside_image"] in timed)]
        seconds, source, is_inside = inside, "Files inside the disk images", True
    else:
        seconds = report.get("algorithm_seconds") or {}
        if len(seconds) < 2:
            return None
        files = [r for r in report["files"] if not r.get("inside_image") and r["status"] == "ok"
                 and (timed is None or r["path"] in timed)]
        source, is_inside = "Selected files", False
    data = sum(r.get("size_bytes", 0) for r in files)
    free = available_memory_bytes()
    sample = report.get("sample_timing")
    if sample and len(sample.get("seconds", {})) >= 2:
        return {"seconds": sample["seconds"], "files": sample["files"], "bytes": sample["bytes"],
                "source": "Sample", "inside": sample["inside"], "drive_bound": False, "sample": True,
                "full_files": sample["full_files"], "full_bytes": sample["full_bytes"]}
    return {"seconds": seconds, "files": len(files), "bytes": data, "source": source, "inside": is_inside,
            "drive_bound": bool(free) and data > free // 2, "sample": False}


def make_app_worker_pool():
    """Warm process pool for small-file batching (same workers as the engine's make_worker_pool)."""
    from concurrent.futures import ProcessPoolExecutor
    count = max(1, physical_cpu_count())
    pool = ProcessPoolExecutor(max_workers=count, initializer=_worker_ignores_interrupt)
    for future in [pool.submit(_engine._worker_ready) for _ in range(count * 2)]:
        future.result()
    return pool


def startup_note(message: str) -> None:
    """Progress line in the terminal while the window is being built."""
    try:
        print("[startup] " + message, flush=True)
    except Exception:
        pass


def enable_dpi_awareness() -> None:
    """Sharp text on high-DPI Windows displays (must run before the Tk root exists)."""
    if os.name != "nt":
        return
    try:
        import ctypes
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass


def setup_scaling(root: tk.Tk) -> None:
    global SCALE
    try:
        SCALE = max(1.0, min(3.0, float(root.winfo_fpixels("1i")) / 96.0))
    except Exception:
        SCALE = 1.0


def S(value: float) -> int:
    """Pixels scaled to the display (fonts are in points and scale on their own)."""
    return int(round(value * SCALE))


def setup_fonts(root: tk.Tk) -> None:
    families = set(tkfont.families(root))

    def pick(*names: str) -> Optional[str]:
        return next((name for name in names if name in families), None)

    body = pick("Segoe UI", "Helvetica Neue", "Helvetica", "Arial") or "TkDefaultFont"
    mono = pick("Cascadia Mono", "Consolas", "Menlo", "DejaVu Sans Mono", "Courier New") or "TkFixedFont"
    din_semi = pick("Bahnschrift SemiBold")
    din = pick("Bahnschrift")
    if din_semi:
        def display(size: int, heavy: bool = False) -> Tuple:
            return (pick("Bahnschrift Bold") if heavy and pick("Bahnschrift Bold") else din_semi, size)
    elif din:
        def display(size: int, heavy: bool = False) -> Tuple:
            return (din, size, "bold")
    else:
        fallback = pick("Segoe UI Semibold") or body

        def display(size: int, heavy: bool = False) -> Tuple:
            return (fallback, size, "bold") if fallback == body or heavy else (fallback, size)
    F.update({
        "title": display(21), "brand": display(16), "h2": display(12), "num": display(17),
        "word": display(22, heavy=True), "lane": display(13), "body": (body, 10),
        "body_b": (body, 10, "bold"), "small": (body, 9), "small_b": (body, 9, "bold"),
        "nav": (body, 11), "nav_on": (body, 11, "bold"), "sub": (body, 9),
        "button": (body, 10), "button_b": (body, 10, "bold"), "button_lg": display(12),
        "mono": (mono, 10), "mono_b": (mono, 10, "bold"), "mark": (body, 9, "bold"),
    })


# ─────────────────────────────────────────────────────────────────────────────
# Formatting
# ─────────────────────────────────────────────────────────────────────────────

def fmt_duration_ms(value: Optional[float]) -> str:
    """'0.42 ms', '54.62 s', '1 min 52 s', '1 hr 5 min'."""
    if value is None:
        return "N/A"
    try:
        ms = float(value)
    except (TypeError, ValueError):
        return "N/A"
    if ms < 0:
        return "N/A"
    if ms < 1000:
        return "%.2f ms" % ms
    seconds = ms / 1000.0
    if round(seconds, 2) < 60:
        return "%.2f s" % seconds
    whole = int(round(seconds))
    if whole < 3600:
        return "%d min %d s" % divmod(whole, 60)
    minutes = int(round(seconds / 60.0))
    return "%d hr %d min" % divmod(minutes, 60)


def fmt_rate(mib_s: Optional[float]) -> str:
    if mib_s is None:
        return "N/A"
    value = float(mib_s)
    if value >= 1024:
        return "%.2f GiB/s" % (value / 1024)
    if 0 < value < 1:
        return "%.2f KiB/s" % (value * 1024)
    return "%.1f MiB/s" % value


def fmt_pct(value: Optional[float], digits: int = 1) -> str:
    return "N/A" if value is None else ("%." + str(digits) + "f %%") % float(value)


def fmt_mib(value: Optional[float]) -> str:
    if value is None:
        return "N/A"
    value = float(value)
    return "%.2f GiB" % (value / 1024) if value >= 1024 else "%.1f MiB" % value


def fmt_x(value: Optional[float]) -> str:
    return "N/A" if value is None else "%.2fx" % value


def fmt_p(value: Optional[float]) -> str:
    if value is None:
        return "N/A"
    return "< 0.001" if value < 0.001 else "%.3f" % value


def fmt_count(value: Any) -> str:
    try:
        return "{:,}".format(int(value))
    except (TypeError, ValueError):
        return str(value)


def plural(count: int, word: str, many: Optional[str] = None) -> str:
    return "%s %s" % (fmt_count(count), word if count == 1 else (many or word + "s"))


def sanitize(text: str) -> str:
    """Engine messages in the vocabulary of the application (no internal codes)."""
    text = re.sub(r"\s*\((?:thesis )?(?:Section|Table|Eq\.)\s*[\d.–-]+\)", "", str(text))
    text = re.sub(r"\(Eq\. (\d+)\)", r"(formula \1)", text)
    text = re.sub(r"\bEq\. (\d+)", r"formula \1", text)
    text = re.sub(r"\bthesis ", "", text)
    for code, name in CONFIG_NAMES.items():
        text = re.sub(r"\b%s(?: Baseline BLAKE3| Buffer sizing only| Batching only| Threading only|"
                      r" Full optimized implementation| MD5 \(reference\)| SHA-256 \(reference\))?(?!\w)" % code,
                      name, text)
    text = text.replace("Table 7", "the buffer table").replace(" · ", ", ")
    return re.sub(r"[ \t]{2,}", " ", text).strip()


def friendly_progress(message: str) -> str:
    for prefix, text in (("V1", "Checking the published test vectors"),
                         ("V3", "Checking agreement with baseline BLAKE3"),
                         ("H1/H3", "Hashing the collision and distribution test inputs"),
                         ("H2", "Running the avalanche effect test"),
                         ("H4", "Running the deterministic output test")):
        if message.startswith(prefix):
            return text
    return sanitize(message)


def timestamp() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def open_folder(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        if os.name == "nt":
            os.startfile(str(path))  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", str(path)])
        else:
            subprocess.Popen(["xdg-open", str(path)])
    except Exception as exc:
        messagebox.showerror("Cannot open folder", str(exc))


def method_text(record: Dict[str, Any]) -> str:
    method = record.get("method", "")
    found = re.search(r"(\d+) threads?", method)
    threads = found.group(1) if found else None
    thread_text = "" if not threads else ", %s thread%s" % (threads, "" if threads == "1" else "s")
    if "background-read" in method:
        return "sequential background read" + thread_text
    if "mmap" in method:
        return "memory-mapped read" + thread_text
    if "inside disk image" in method:
        return "read from the disk image" + thread_text
    if method.startswith("batched"):
        return "hashed in a batch of small files"
    if method.startswith("single-thread"):
        return "single-thread read"
    return method


# ─────────────────────────────────────────────────────────────────────────────
# Result models (pure functions, shared by the benchmark and the Autopsy import)
# ─────────────────────────────────────────────────────────────────────────────

def _role(code: str) -> str:
    return {"C0": "baseline", "C4": "optimized", "R1": "reference", "R2": "reference"}.get(code, "technique")


def _result_tag(role: str, verdict: Optional[str]) -> Tuple[str, str]:
    if role == "baseline":
        return "BASELINE", "seal"
    if role == "reference":
        return "REFERENCE", "ref"
    return {"significantly faster": ("FASTER", "ok"), "significantly slower": ("SLOWER", "bad"),
            "no significant difference": ("NO DIFFERENCE", "warn")}.get(verdict or "", ("N/A", "ref"))


def _row(code: str, time_stats: Dict[str, Any], throughput: Optional[float], cpu: Optional[float],
         memory: Optional[float], comparison: Optional[Dict[str, Any]], base_mean: Optional[float]
         ) -> Dict[str, Any]:
    role = _role(code)
    mean = time_stats.get("mean")
    speed = comparison.get("speedup") if comparison else None
    if speed is None and base_mean and mean:
        speed = base_mean / mean
    if code == "C0" and mean:
        speed = 1.0
    tag, tone = _result_tag(role, comparison.get("verdict") if comparison else None)
    return {
        "code": code, "name": CONFIG_NAMES.get(code, code), "role": role,
        "n": time_stats.get("n"), "mean_ms": mean, "sd_ms": time_stats.get("stdev"),
        "ci95_ms": time_stats.get("ci95"), "cv": time_stats.get("cv_percent"),
        "throughput": throughput, "cpu": cpu, "memory": memory, "speedup": speed,
        "reduction": comparison.get("percent_time_reduction") if comparison else None,
        "verdict": comparison.get("verdict") if comparison else None,
        "shapiro_p": comparison.get("shapiro_p") if comparison else None,
        "normal": comparison.get("differences_normal") if comparison else None,
        "test": comparison.get("test") if comparison else None,
        "p_holm": comparison.get("p_holm") if comparison else None,
        "d": comparison.get("cohens_d") if comparison else None,
        "magnitude": comparison.get("effect_magnitude") if comparison else None,
        "tag": tag, "tone": tone,
    }


def _amdahl_row(code: str, speed: Optional[float], fraction: Optional[float], threads: Optional[int]
                ) -> Optional[Dict[str, Any]]:
    if speed is None or fraction is None:
        return None
    limit = 1.0 / (1.0 - fraction) if fraction < 1.0 else None
    return {"code": code, "name": CONFIG_NAMES[code], "speedup": speed, "portion": fraction,
            "limit": limit, "threads": threads}


def _group_rows(rows: Sequence[Dict[str, Any]], kind: str) -> List[Dict[str, Any]]:
    out = []
    order = {name: index for index, name in enumerate(SIZE_RANGE_NAMES)}
    for row in rows:
        label = SIZE_RANGE_BY_TIER.get(row["group"], row["group"]) if kind == "size_tier" else row["group"]
        standard, optimized = row.get("C0"), row.get("C4")
        out.append({"group": label, "files": row.get("files"), "bytes": row.get("bytes"),
                    "standard": standard, "optimized": optimized,
                    "speedup": optimized / standard if standard and optimized else None})
    if kind == "size_tier":
        out.sort(key=lambda r: order.get(r["group"], 99))
    return out


def summary_verdict(rows: Sequence[Dict[str, Any]], trials: int) -> Tuple[str, str, str]:
    """(word, tone, sentence) for the top of the results."""
    by_code = {r["code"]: r for r in rows}
    target = by_code.get("C4") or next((by_code[c] for c in ("C3", "C2", "C1") if c in by_code), None)
    if target is None or target.get("speedup") is None:
        return ("MEASURED", "seal", "Add at least one optimization technique to compare it with Standard BLAKE3.")
    name, speed, verdict = target["name"], target["speedup"], target.get("verdict")
    trial_text = "%s paired trials" % fmt_count(trials) if trials != 1 else "1 trial"
    if verdict == "significantly faster":
        return ("%.2fx FASTER" % speed, "ok",
                "%s was %.2fx faster than Standard BLAKE3, reducing execution time by %.1f %% across %s. "
                "The improvement is statistically significant with a %s effect size."
                % (name, speed, target.get("reduction") or 0.0, trial_text, target.get("magnitude") or "measured"))
    if verdict == "significantly slower":
        return ("%.2fx SLOWER" % (1 / speed), "bad",
                "%s was %.2fx slower than Standard BLAKE3 across %s. The difference is statistically "
                "significant." % (name, 1 / speed, trial_text))
    if verdict == "no significant difference":
        return ("NO DIFFERENCE", "warn",
                "%s ran at %.2fx the speed of Standard BLAKE3 across %s, but the difference is not "
                "statistically significant." % (name, speed, trial_text))
    return ("%.2fx" % speed, "seal",
            "%s ran at %.2fx the speed of Standard BLAKE3. At least 3 trials are needed to test "
            "significance." % (name, speed))


CV_LIMIT = 10.0


def reliability_verdict(rows: Sequence[Dict[str, Any]], trials: int) -> Tuple[str, str, str]:
    """The summary verdict from the statistical tests (no separate reliability label)."""
    return summary_verdict(rows, trials)


def tidy_warnings(warnings: Sequence[str]) -> List[str]:
    """Group the engine's notes into a few plain sentences."""
    out: List[str] = []
    unstable = []
    reference_unstable = []
    reference_names = {CONFIG_NAMES["R1"].lower(), CONFIG_NAMES["R2"].lower()}
    for warning in warnings:
        found = re.match(r"(.+?): CV ([\d.]+) % exceeds", warning)
        if found:
            continue                     # variation is reported as CV in the Statistics view
        elif "was not built from the current" in warning:
            out.append("The packaged engine does not match the current engine source, so the Python source engine "
                       "was used. Rebuild the engine with dev\\build_sidecar.ps1 so the benchmark uses the same "
                       "engine as Autopsy.")
        elif warning.startswith("The Python source engine was used instead"):
            continue
        else:
            out.append(warning)
    if unstable:
        worst = max(cv for _n, cv in unstable)
        out.insert(0, "Times varied too much between trials in %s: %s (up to %.1f %%; the limit is %.0f %%). Close "
                      "other programs, keep the computer plugged in, and use evidence that fits in free memory."
                   % (plural(len(unstable), "configuration"), ", ".join(n for n, _cv in unstable), worst, CV_LIMIT))
    if reference_unstable:
        out.append("%s also varied by up to %.1f %%. %s and do%s not affect the verdict." % (
            " and ".join(n for n, _cv in reference_unstable), max(cv for _n, cv in reference_unstable),
            "They are reference points only" if len(reference_unstable) > 1 else "It is a reference point only",
            "" if len(reference_unstable) > 1 else "es"))
    return out


def variation_figure(rows: Sequence[Dict[str, Any]]) -> Tuple[str, str, Optional[str]]:
    """Highest variation among the BLAKE3 configurations, the same number the verdict uses."""
    cvs = [r["cv"] for r in rows if r.get("cv") is not None and r["role"] != "reference"]
    if not cvs:
        return ("N/A", "highest coefficient of variation", None)
    return (fmt_pct(max(cvs)), "highest coefficient of variation of the BLAKE3 times", None)


def model_from_benchmark(report: Dict[str, Any]) -> Dict[str, Any]:
    comparisons = {c["candidate"]: c for c in report.get("comparisons", [])}
    summary = report["summary"]
    base_mean = summary.get("C0", {}).get("elapsed_ms", {}).get("mean")
    rows = []
    for code in CONFIG_ORDER:
        if code not in summary:
            continue
        item = summary[code]
        rows.append(_row(code, item["elapsed_ms"], item["throughput_mib_s"]["mean"],
                         item["cpu_percent"]["mean"], item["peak_rss_mib"]["mean"],
                         comparisons.get(code), base_mean))
    trials = report.get("design", {}).get("trials_per_configuration") or (rows[0]["n"] if rows else 0)
    amdahl = [r for r in (_amdahl_row(code, a.get("observed_speedup"), a.get("parallel_fraction"),
                                      a.get("threads")) for code, a in sorted(report.get("amdahl", {}).items()))
              if r]
    workload = report.get("workload", {})
    groups = report.get("groups") or {}
    design = report.get("design", {})
    excluded = len(design.get("excluded_blocks") or [])
    passes = int(design.get("passes_per_trial") or 1)
    word, tone, sentence = reliability_verdict(rows, trials)
    trial_caption = "trials per configuration, %s%s" % (
        "none replaced" if not excluded else "%s replaced as outliers" % plural(excluded, "block"),
        "" if passes == 1 else ", each the median of %d passes" % passes)
    return {
        "source": "benchmark", "rows": rows, "trials": trials, "excluded": excluded,
        "word": word, "tone": tone, "sentence": sentence,
        "figures": [
            (fmt_count(trials), trial_caption, None),
            ("100.00 %", "digest agreement: every hash matched the reference", "ok"),
            (fmt_count(workload.get("files", 0)), "files, %s in total" % format_size(workload.get("total_bytes", 0)),
             None),
            variation_figure(rows),
        ],
        "context": "Mean of %s on this computer" % plural(trials, "trial"),
        "amdahl": amdahl, "cores": physical_cpu_count(),
        "groups": {"category": _group_rows(groups.get("category", []), "category"),
                   "size_tier": _group_rows(groups.get("size_tier", []), "size_tier")},
        "groups_note": "Engine hashing speed per file group, over every trial.",
        "warnings": tidy_warnings([sanitize(w) for w in report.get("warnings", [])]),
    }


def model_from_autopsy(analysis: Dict[str, Any], trial_rows: Sequence[Dict[str, Any]], image: str,
                       metric: str, file_groups: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    source = next((d for d in analysis.get("data_sources", []) if d["data_source"] == image), None)
    if source is None:
        return None
    scope = next((s for s in source["scopes"] if s["metric"] == metric), None)
    if scope is None:
        return None
    comparisons = {c["candidate"]: c for c in scope.get("comparisons", [])}
    configurations = scope["configurations"]
    base_mean = configurations.get("C0", {}).get("execution_time_ms", {}).get("mean")
    rows = []
    for code in CONFIG_ORDER:
        if code not in configurations:
            continue
        entry = configurations[code]
        rows.append(_row(code, entry["execution_time_ms"], entry["throughput_mib_s"]["mean"],
                         entry["cpu_mean_percent"]["mean"], entry["peak_rss_mib"]["mean"],
                         comparisons.get(code), base_mean))
    image_rows = [r for r in trial_rows if str(r.get("data_source", "")) == image]
    excluded = [e for e in analysis.get("excluded_runs", []) if e.get("data_source") == image]
    trials = max((r["n"] or 0) for r in rows) if rows else 0
    try:
        cores = int(float(next(r.get("physical_cores") for r in image_rows if r.get("physical_cores"))))
    except (StopIteration, TypeError, ValueError):
        cores = None
    amdahl = [r for r in (_amdahl_row(code, comparisons[code].get("speedup"),
                                      comparisons[code].get("amdahl_parallel_fraction"), cores)
                          for code in ("C3", "C4") if code in comparisons) if r]

    def lowest(key: str, blake3_only: bool = False) -> Optional[float]:
        values = []
        for row in image_rows:
            if blake3_only and str(row.get("configuration", "")).upper() not in ("C0", "C1", "C2", "C3", "C4"):
                continue
            try:
                values.append(float(row.get(key)))
            except (TypeError, ValueError):
                continue
        return min(values) if values else None

    agreement, completeness = lowest("digest_agreement_percent", True), lowest("completeness_percent")
    latest = next((r for r in reversed(image_rows) if r.get("readable_files")), {})
    word, tone, sentence = reliability_verdict(rows, trials)
    groups_source = None
    if file_groups:
        sources = file_groups.get("data_sources", {})
        groups_source = sources.get(image) or (next(iter(sources.values())) if len(sources) == 1 else None)
    scope_text = "readable files" if metric == "file_hashing_ms" else "the complete evidence source"
    return {
        "source": "autopsy", "rows": rows, "trials": trials, "excluded": len(excluded),
        "word": word, "tone": tone, "sentence": sentence,
        "figures": [
            (fmt_count(trials), "trials per configuration, %s" % (
                "none excluded" if not excluded else "%d excluded" % len(excluded)), None),
            (fmt_pct(agreement, 2), "digest agreement, lowest run",
             "ok" if agreement == 100.0 else ("bad" if agreement is not None else None)),
            (fmt_pct(completeness, 2), ("report completeness, %s of %s readable files" % (
                fmt_count(latest.get("files_hashed", "?")), fmt_count(latest.get("readable_files", "?"))))
             if latest else "report completeness, lowest run",
             "ok" if completeness == 100.0 else ("warn" if completeness is not None else None)),
            variation_figure(rows),
        ],
        "context": "Mean of %s on %s" % (plural(trials, "trial"), scope_text),
        "amdahl": amdahl, "cores": cores,
        "groups": ({"category": _group_rows(groups_source["category"], "category"),
                    "size_tier": _group_rows(groups_source["size_tier"], "size_tier")}
                   if groups_source and metric == "file_hashing_ms" else None),
        "groups_note": ("End-to-end hashing speed per file group, over every run in the per-file lists."
                        if metric == "file_hashing_ms" else
                        "Results by category and size range cover readable files. Switch the scope to "
                        "Readable files to see them."),
        "warnings": tidy_warnings([sanitize(w) for w in analysis.get("warnings", []) if image in w or ":" not in w]),
    }


# ─────────────────────────────────────────────────────────────────────────────
# Widgets
# ─────────────────────────────────────────────────────────────────────────────

def frame(parent, bg: str = "panel", **kw) -> tk.Frame:
    return tk.Frame(parent, bg=P[bg], **kw)


def label(parent, text: str = "", *, fg: str = "text", bg: str = "panel", font: str = "body", **kw) -> tk.Label:
    kw.setdefault("anchor", "w")
    return tk.Label(parent, text=text, fg=P[fg], bg=P[bg], font=F[font], **kw)


def hline(parent, bg: str = "rule") -> tk.Frame:
    return tk.Frame(parent, bg=P[bg], height=1)


class WrapLabel(tk.Label):
    """A label whose text wraps to the width it is given."""

    def __init__(self, parent, text: str = "", *, fg: str = "muted", bg: str = "panel", font: str = "body",
                 **kw):
        kw.setdefault("anchor", "w")
        kw.setdefault("justify", "left")
        super().__init__(parent, text=text, fg=P[fg], bg=P[bg], font=F[font], **kw)
        self.bind("<Configure>", self._wrap, add="+")

    def _wrap(self, event):
        width = max(S(80), event.width - 2)
        if abs(int(float(self.cget("wraplength") or 0)) - width) > 2:
            self.configure(wraplength=width)


class Tooltip:
    """Plain hover hint."""

    def __init__(self, widget: tk.Widget, text_for: Callable[[Any], Optional[str]]):
        self.widget, self.text_for = widget, text_for
        self.tip: Optional[tk.Toplevel] = None
        self._after = None
        self._text = None
        widget.bind("<Motion>", self._motion, add="+")
        widget.bind("<Leave>", lambda _e: self.hide(), add="+")

    def _motion(self, event):
        text = self.text_for(event)
        if text != self._text:
            self.hide()
            self._text = text
            if text:
                self._after = self.widget.after(450, lambda: self.show(text, event.x_root, event.y_root))

    def show(self, text: str, x: int, y: int):
        self.tip = tk.Toplevel(self.widget)
        self.tip.wm_overrideredirect(True)
        self.tip.wm_geometry("+%d+%d" % (x + S(12), y + S(14)))
        tk.Label(self.tip, text=text, bg=P["ink"], fg=P["panel"], font=F["small"], justify="left",
                 wraplength=S(300), padx=S(10), pady=S(6)).pack()

    def hide(self):
        if self._after:
            self.widget.after_cancel(self._after)
            self._after = None
        if self.tip is not None:
            self.tip.destroy()
            self.tip = None
        self._text = None


class Btn(tk.Label):
    """Flat button. kinds: go (filled), plain (outlined), link (text only)."""

    KINDS = {"go": ("seal", "on_seal", "seal_hover"), "plain": ("panel", "text", "hover"),
             "link": (None, "seal", None)}
    SIZES = {"sm": (9, 3, "small"), "md": (14, 6, "button"), "lg": (24, 9, "button_lg")}

    def __init__(self, parent, text: str, command: Optional[Callable] = None, *, kind: str = "plain",
                 size: str = "md", bg: str = "panel"):
        self._kind, self._bg_token, self._command, self._enabled = kind, bg, command, True
        background, foreground, _hover = self.KINDS[kind]
        padx, pady, font = self.SIZES[size]
        padx, pady = S(padx), S(pady)
        if kind == "go" and size != "lg":
            font = "button_b"
        super().__init__(parent, text=text, bg=P[background or bg], fg=P[foreground], font=F[font],
                         padx=padx if kind != "link" else S(4), pady=pady, cursor="hand2", takefocus=1,
                         highlightthickness=1, highlightbackground=P["field_line"] if kind == "plain"
                         else P[background or bg], highlightcolor=P["seal"])
        self.bind("<Enter>", self._enter)
        self.bind("<Leave>", self._leave)
        self.bind("<ButtonRelease-1>", self._click)
        self.bind("<Return>", lambda _e: self.invoke())
        self.bind("<space>", lambda _e: self.invoke())

    def invoke(self):
        if self._enabled and self._command:
            self._command()

    def _enter(self, _event=None):
        if not self._enabled:
            return
        hover = self.KINDS[self._kind][2]
        if hover:
            tk.Label.configure(self, bg=P[hover])
        else:
            tk.Label.configure(self, fg=P["seal_hover"])

    def _leave(self, _event=None):
        self._apply()

    def _click(self, event):
        if 0 <= event.x <= self.winfo_width() and 0 <= event.y <= self.winfo_height():
            self.invoke()

    def _apply(self):
        background, foreground, _hover = self.KINDS[self._kind]
        bg = P[background or self._bg_token]
        if not self._enabled:
            bg = P["well"] if self._kind != "link" else P[self._bg_token]
        tk.Label.configure(self, bg=bg, fg=P[foreground] if self._enabled else P["faint"],
                           cursor="hand2" if self._enabled else "arrow",
                           highlightbackground=P["field_line"] if self._kind == "plain" else bg)

    def set_text(self, text: str) -> None:
        tk.Label.configure(self, text=text)

    def set_enabled(self, enabled: bool) -> None:
        self._enabled = enabled
        self._apply()


class AddButton(Btn):
    """One button to add evidence: files (disk images included) or a whole folder."""

    def __init__(self, parent, add_files: Callable, add_folder: Callable, *, bg: str = "panel",
                 text: str = "Add files  ▾"):
        super().__init__(parent, text, self._open, kind="go", bg=bg)
        self._menu = tk.Menu(self, tearoff=0)
        self._menu.add_command(label="Files or disk images…", command=add_files)
        self._menu.add_command(label="A folder, with its subfolders…", command=add_folder)

    def _open(self):
        try:
            self._menu.tk_popup(self.winfo_rootx(), self.winfo_rooty() + self.winfo_height())
        finally:
            try:
                self._menu.grab_release()
            except tk.TclError:
                pass


class Flow(tk.Frame):
    """Lays its children out left to right and wraps them onto new lines when narrow."""

    def __init__(self, parent, bg: str = "panel", gap: int = 8, vgap: int = 8):
        super().__init__(parent, bg=P[bg])
        self._items: List[Tuple[tk.Widget, int]] = []
        self._hidden: set = set()
        self._gap, self._vgap, self._last = S(gap), S(vgap), None
        self.bind("<Configure>", self._layout, add="+")

    def add(self, widget: tk.Widget, extra_gap: int = 0) -> tk.Widget:
        self._items.append((widget, S(extra_gap)))
        self.after_idle(self._layout)
        return widget

    def set_visible(self, widget: tk.Widget, visible: bool) -> None:
        if visible:
            self._hidden.discard(widget)
        else:
            self._hidden.add(widget)
            widget.place_forget()
        self._layout()

    def _layout(self, _event=None):
        width = self.winfo_width()
        if width <= 1:
            width = 10000
        x = y = line_h = 0
        for widget, extra in self._items:
            if not widget.winfo_exists() or widget in self._hidden:
                continue
            w, h = widget.winfo_reqwidth(), widget.winfo_reqheight()
            if x and x + extra + w > width:
                x, y, line_h = 0, y + line_h + self._vgap, 0
            elif x:
                x += extra
            widget.place(in_=self, x=x, y=y)
            x += w + self._gap
            line_h = max(line_h, h)
        height = y + line_h
        if height != self._last:
            self._last = height
            self.configure(height=max(1, height))


class Panel(tk.Frame):
    """Bordered surface."""

    def __init__(self, parent, *, bg: str = "panel", pady: Tuple[int, int] = (0, 18)):
        super().__init__(parent, bg=P[bg], highlightthickness=1, highlightbackground=P["rule"],
                         highlightcolor=P["rule"])
        self.pack(fill="x", pady=(S(pady[0]), S(pady[1])))


class PanelHeader(tk.Frame):
    def __init__(self, panel: tk.Widget, title: str, aside: str = ""):
        super().__init__(panel, bg=P["panel"])
        self.pack(fill="x")
        row = frame(self)
        row.pack(fill="x", padx=S(20), pady=(S(12), S(11)))
        self.tools = frame(row)
        self.tools.pack(side="right", padx=(S(12), 0))
        self.title = label(row, title, fg="ink", font="h2")
        self.title.pack(side="left", anchor="w")
        self.aside = WrapLabel(row, aside, fg="muted", font="small")
        if aside:
            self.aside.pack(side="left", fill="x", expand=True, padx=(S(12), 0), pady=(S(3), 0))
        hline(self).pack(fill="x")


class NoteRow(tk.Frame):
    """Footnote strip at the bottom of a panel."""

    def __init__(self, panel: tk.Widget, text: str = ""):
        super().__init__(panel, bg=P["well"])
        hline(self).pack(fill="x")
        self.text = WrapLabel(self, text, fg="muted", bg="well", font="small")
        self.text.pack(fill="x", padx=S(20), pady=S(9))


class TabBar(tk.Frame):
    def __init__(self, parent, items: Sequence[Tuple[str, str]], command: Callable[[str], None],
                 bg: str = "paper"):
        super().__init__(parent, bg=P[bg])
        self._command, self._bg, self._items = command, bg, {}
        row = frame(self, bg=bg)
        row.pack(fill="x", anchor="w")
        for key, text in items:
            cell = frame(row, bg=bg)
            cell.pack(side="left", padx=(0, S(26)))
            name = label(cell, text, fg="muted", bg=bg, font="body", cursor="hand2", takefocus=1)
            name.pack(anchor="w", pady=(0, S(8)))
            bar = frame(cell, bg=bg, height=S(2))
            bar.pack(fill="x")
            for widget in (cell, name):
                widget.bind("<Button-1>", lambda _e, k=key: self.select(k))
            name.bind("<Return>", lambda _e, k=key: self.select(k))
            self._items[key] = (name, bar)
        hline(self).pack(fill="x")
        self.current = items[0][0]
        self._paint()

    def select(self, key: str):
        self.current = key
        self._paint()
        self._command(key)

    def _paint(self):
        for key, (name, bar) in self._items.items():
            on = key == self.current
            name.configure(fg=P["ink"] if on else P["muted"], font=F["body_b"] if on else F["body"])
            bar.configure(bg=P["seal"] if on else P[self._bg])


class Segmented(tk.Frame):
    """A row of mutually exclusive options."""

    def __init__(self, parent, options: Sequence[Tuple[str, str]], command: Callable[[str], None],
                 value: Optional[str] = None, bg: str = "panel", style: str = "solid"):
        super().__init__(parent, bg=P["field_line"] if style == "solid" else P[bg])
        self._command, self._style, self._bg, self._labels = command, style, bg, {}
        for index, (key, text) in enumerate(options):
            item = tk.Label(self, text=text, font=F["body"], padx=S(13), pady=S(5), cursor="hand2",
                            takefocus=1, bg=P["panel"], fg=P["soft"])
            item.pack(side="left", padx=(0 if index == 0 else (1 if style == "solid" else S(4)), 0),
                      pady=1 if style == "solid" else 0)
            item.bind("<Button-1>", lambda _e, k=key: self.select(k))
            item.bind("<Return>", lambda _e, k=key: self.select(k))
            self._labels[key] = item
        if style == "solid":
            list(self._labels.values())[0].pack_configure(padx=(1, 0))
            list(self._labels.values())[-1].pack_configure(padx=(1, 1))
        self.value = value or options[0][0]
        self._paint()

    def select(self, key: str, notify: bool = True):
        self.value = key
        self._paint()
        if notify:
            self._command(key)

    def _paint(self):
        for key, item in self._labels.items():
            on = key == self.value
            if self._style == "solid":
                item.configure(bg=P["ink"] if on else P["panel"], fg=P["panel"] if on else P["soft"])
            else:
                item.configure(bg=P["panel"] if on else P[self._bg], fg=P["ink"] if on else P["soft"],
                               font=F["body_b"] if on else F["body"],
                               highlightthickness=1, highlightbackground=P["rule"] if on else P[self._bg])


def fmt_eta(seconds: float) -> str:
    """Remaining time in whole units: 45 s, 3 min 10 s, 1 hr 5 min."""
    seconds = max(1, int(round(seconds)))
    if seconds < 60:
        return "%d s" % seconds
    if seconds < 3600:
        return "%d min %d s" % divmod(seconds, 60)
    return "%d hr %d min" % (seconds // 3600, seconds % 3600 // 60)


def clean_progress(message: str) -> str:
    """Engine progress without its own time estimate (the meter shows one)."""
    text = sanitize(message)
    text = re.sub(r",?\s*about [^,]*? left", "", text)
    return re.sub(r"\s+,", ",", text).strip(" ,")


class Meter(tk.Frame):
    """Progress line: message, time left and a thin bar.

    The time left comes from the recent rate of progress (the last 30 seconds, or the
    whole run when shorter), and counts down every second between progress updates.
    """

    WINDOW = 30.0

    def __init__(self, parent, bg: str = "well"):
        super().__init__(parent, bg=P[bg])
        top = frame(self, bg=bg)
        top.pack(fill="x")
        self._message = label(top, "", fg="muted", bg=bg, font="small")
        self._message.pack(side="left")
        self._detail = label(top, "", fg="muted", bg=bg, font="small")
        self._detail.pack(side="right")
        self._bar = ttk.Progressbar(self, mode="determinate", maximum=1000, style="B3.Horizontal.TProgressbar")
        self._bar.pack(fill="x", pady=(S(5), 0))
        self._started = 0.0
        self._history: List[Tuple[float, float]] = []
        self._eta_at: Optional[Tuple[float, float]] = None     # (time of estimate, seconds left then)
        self._running = False
        self._tick_job = None

    def set(self, message: str, fraction: Optional[float] = None, detail: str = "", tone: str = "muted"):
        """Show a message; ends any countdown (used for idle, finished, cancelled and failed states)."""
        self._running = False
        self._show(message, fraction, detail, tone)

    def _show(self, message: str, fraction: Optional[float] = None, detail: str = "", tone: str = "muted"):
        self._message.configure(text=message, fg=P[tone], font=F["small_b"] if tone != "muted" else F["small"])
        self._detail.configure(text=detail)
        if fraction is not None:
            self._bar["value"] = int(max(0.0, min(1.0, fraction)) * 1000)

    def start(self, message: str):
        self._started = time.perf_counter()
        self._history = [(self._started, 0.0)]
        self._eta_at = None
        self._running = True
        self._show(message, 0.0, "Estimating time left")
        self._schedule_tick()

    def _estimate(self, now: float, fraction: float) -> Optional[float]:
        history = self._history
        if fraction <= 0.0 or now - self._started < 3.0:
            return None
        recent = [point for point in history if now - point[0] <= self.WINDOW]
        first = recent[0] if recent and recent[0] is not history[-1] else history[0]
        span, gained = now - first[0], fraction - first[1]
        if span <= 0.5 or gained <= 0:
            span, gained = now - self._started, fraction       # fall back to the whole run
        if gained <= 0:
            return None
        return span * (1.0 - fraction) / gained

    def progress(self, message: str, fraction: float):
        now = time.perf_counter()
        fraction = max(0.0, min(1.0, fraction))
        if not self._history or fraction >= self._history[-1][1]:
            self._history.append((now, fraction))
            cutoff = now - self.WINDOW * 2
            while len(self._history) > 2 and self._history[1][0] < cutoff:
                self._history.pop(0)
        remaining = self._estimate(now, fraction) if fraction < 1.0 else 0.0
        if remaining is not None:
            self._eta_at = (now, remaining)
        if self._running:
            self._show(message, fraction, self._left_text(now))

    def _left_text(self, now: float) -> str:
        if not self._running:
            return ""
        if self._eta_at is None:
            return "Estimating time left"
        left = self._eta_at[1] - (now - self._eta_at[0])
        return "About %s left" % fmt_eta(left) if left >= 1.5 else "Almost done"

    def _schedule_tick(self):
        if self._tick_job is not None:
            try:
                self.after_cancel(self._tick_job)
            except tk.TclError:
                pass
        self._tick_job = self.after(1000, self._tick)

    def _tick(self):
        self._tick_job = None
        if not self._running:
            return
        try:
            self._detail.configure(text=self._left_text(time.perf_counter()))
        except tk.TclError:
            return
        self._schedule_tick()

    def stop(self):
        self._running = False

    def finish(self, message: str, tone: str = "ok"):
        self.set(message, 1.0, "Took %s" % fmt_duration_ms((time.perf_counter() - self._started) * 1000), tone)

    def elapsed_ms(self) -> float:
        return (time.perf_counter() - self._started) * 1000


class FigureGrid(tk.Frame):
    """Key numbers in a row, divided by thin rules; reflows to 2 or 1 columns when narrow."""

    def __init__(self, parent, bg: str = "panel"):
        super().__init__(parent, bg=P[bg])
        self._cells: List[Tuple[tk.Frame, tk.Frame, tk.Label, tk.Label]] = []
        self._cols = 0
        self.bind("<Configure>", lambda e: self._reflow(e.width), add="+")

    def set(self, figures: Sequence[Tuple[str, str, Optional[str]]]):
        for cell, *_rest in self._cells:
            cell.destroy()
        self._cells = []
        for value, text, tone in figures:
            cell = frame(self)
            line = frame(cell, bg="rule2", width=1)
            body = frame(cell)
            body.pack(side="left", fill="both", expand=True, padx=S(20), pady=(S(11), S(13)))
            number = label(body, value, fg=tone or "ink", font="num")
            number.pack(anchor="w")
            caption = WrapLabel(body, text, fg="muted", font="small")
            caption.pack(fill="x", anchor="w")
            self._cells.append((cell, line, number, caption))
        self._cols = 0
        self._reflow(self.winfo_width())

    def _reflow(self, width: int):
        if not self._cells:
            return
        count = len(self._cells)
        cols = count if width >= S(170) * count else (2 if width >= S(340) and count > 1 else 1)
        if cols == self._cols:
            return
        self._cols = cols
        for index in range(4):
            self.columnconfigure(index, weight=0, uniform="")
        for index in range(cols):
            self.columnconfigure(index, weight=1, uniform="fig")
        for index, (cell, line, _n, _c) in enumerate(self._cells):
            row, col = divmod(index, cols)
            cell.grid(row=row, column=col, sticky="nsew")
            if col:
                line.pack(side="left", fill="y", before=cell.winfo_children()[1])
            else:
                line.pack_forget()


class VerdictBand(tk.Frame):
    """Verdict word, one sentence and the key figures."""

    def __init__(self, parent):
        super().__init__(parent, bg=P["panel"], highlightthickness=1, highlightbackground=P["rule"],
                         highlightcolor=P["rule"])
        self._flag = tk.Frame(self, bg=P["ok"], width=S(7))
        self._flag.pack(side="left", fill="y")
        body = frame(self)
        body.pack(side="left", fill="both", expand=True)
        self._say = frame(body)
        self._say.pack(fill="x", padx=S(20), pady=(S(15), S(14)))
        self._word = label(self._say, "", fg="ok", font="word")
        self._sentence = WrapLabel(self._say, "", fg="soft", font="body")
        self._say.columnconfigure(1, weight=1)
        self._narrow: Optional[bool] = None
        self._say.bind("<Configure>", lambda e: self._layout(e.width), add="+")
        self._layout(800)
        self._line = hline(body, "rule2")
        self.figures = FigureGrid(body)

    def _layout(self, width: int):
        narrow = width < S(560)
        if narrow == self._narrow:
            return
        self._narrow = narrow
        self._word.grid(row=0, column=0, sticky="w")
        if narrow:
            self._sentence.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(S(6), 0))
        else:
            self._sentence.grid(row=0, column=1, sticky="ew", padx=(S(16), 0))

    def set(self, word: str, tone: str, sentence: str,
            figures: Sequence[Tuple[str, str, Optional[str]]] = ()):
        self._flag.configure(bg=P[tone])
        self._word.configure(text=word, fg=P[tone])
        self._sentence.configure(text=sentence)
        if figures:
            self._line.pack(fill="x")
            self.figures.pack(fill="x")
            self.figures.set(figures)
        else:
            self._line.pack_forget()
            self.figures.pack_forget()


class DataTable(tk.Frame):
    """Treeview whose columns share the available width by weight, with horizontal scrolling
    when the window is narrower than the columns' minimum widths."""

    def __init__(self, parent, columns: Sequence[Tuple[str, str, float, int, str]], height: int = 8,
                 hints: Optional[Dict[str, str]] = None, select: str = "browse"):
        super().__init__(parent, bg=P["panel"])
        self.columns = list(columns)
        self.tree = ttk.Treeview(self, columns=[c[0] for c in columns], show="headings", height=height,
                                 style="B3.Treeview", selectmode=select)
        for key, heading, _weight, minimum, anchor in columns:
            text = heading + ("  ⓘ" if hints and key in hints else "")
            self.tree.heading(key, text=text, anchor=anchor)
            self.tree.column(key, width=S(minimum), minwidth=S(min(minimum, 50)), anchor=anchor, stretch=False)
        self._hints = hints or {}
        self._xbar = ttk.Scrollbar(self, orient="horizontal", command=self.tree.xview)
        self._ybar = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
        self.tree.configure(xscrollcommand=self._xbar.set, yscrollcommand=self._ybar.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=1)
        self.tree.bind("<Configure>", self._fit, add="+")
        self._count = 0
        if hints:
            Tooltip(self.tree, self._hint_at)
        self.style_tags()
        _TREES.append(self)

    def _hint_at(self, event) -> Optional[str]:
        if self.tree.identify_region(event.x, event.y) != "heading":
            return None
        column = self.tree.identify_column(event.x)
        try:
            key = self._visible()[int(column.replace("#", "")) - 1]
        except (ValueError, IndexError):
            return None
        return self._hints.get(key)

    def _visible(self) -> List[str]:
        shown = self.tree["displaycolumns"]
        keys = [c[0] for c in self.columns]
        return keys if shown in ("#all", ("#all",)) else list(shown)

    def show_columns(self, keys: Sequence[str]):
        self.tree.configure(displaycolumns=list(keys))
        self._fit()

    def _fit(self, _event=None):
        try:
            width = self.tree.winfo_width()
            if width <= 1:
                return
            visible = self._visible()
            spec = {c[0]: c for c in self.columns}
            minimum = sum(S(spec[k][3]) for k in visible)
            spare = max(0, width - minimum - 2)
            total_weight = sum(spec[k][2] for k in visible) or 1
            for key in visible:
                self.tree.column(key, width=S(spec[key][3]) + int(spare * spec[key][2] / total_weight))
            if minimum > width:
                self._xbar.grid(row=1, column=0, sticky="ew")
            else:
                self._xbar.grid_remove()
            rows = int(self.tree.cget("height"))
            if self._count > rows:
                self._ybar.grid(row=0, column=1, sticky="ns")
            else:
                self._ybar.grid_remove()
        except tk.TclError:
            pass

    def style_tags(self):
        self.tree.tag_configure("odd", background=P["well"])
        self.tree.tag_configure("even", background=P["panel"])
        self.tree.tag_configure("ok", foreground=P["ok"])
        self.tree.tag_configure("bad", foreground=P["bad"])
        self.tree.tag_configure("warn", foreground=P["warn"])
        self.tree.tag_configure("ref", foreground=P["faint"])
        self.tree.tag_configure("strong", foreground=P["ink"])
        self.tree.tag_configure("pending", foreground=P["muted"])

    def clear(self):
        self.tree.delete(*self.tree.get_children())
        self._count = 0
        self._fit()

    def add(self, values: Sequence[Any], tags: Sequence[str] = (), iid: Optional[str] = None,
            index: Any = "end") -> str:
        stripe = "odd" if self._count % 2 else "even"
        kwargs: Dict[str, Any] = {"values": list(values), "tags": tuple(tags) + (stripe,)}
        if iid is not None:
            kwargs["iid"] = iid
        self._count += 1
        item = self.tree.insert("", index, **kwargs)
        if self._count == int(self.tree.cget("height")) + 1:
            self._fit()
        return item

    def set_height(self, rows: int):
        self.tree.configure(height=max(1, rows))
        self._fit()


class SpeedChart(tk.Canvas):
    """Horizontal speedup lanes with a marked 1x line."""

    def __init__(self, parent):
        super().__init__(parent, bg=P["panel"], height=S(60), highlightthickness=0, bd=0)
        self._lanes: List[Tuple[str, float, str]] = []
        self.bind("<Configure>", lambda _e: self.redraw(), add="+")
        _CANVASES.append(self)

    def set(self, lanes: Sequence[Tuple[str, float, str]]):
        self._lanes = [lane for lane in lanes if lane[1] is not None]
        self.redraw()

    def redraw(self):
        self.delete("all")
        self.configure(bg=P["panel"])
        width = max(S(320), self.winfo_width())
        if not self._lanes:
            return
        pad_x, top, lane_h = S(20), S(16), S(34)
        name_w = min(S(190), int(width * 0.32))
        value_w = S(72)
        road_x0 = pad_x + name_w
        road_x1 = width - pad_x - value_w
        road_w = max(S(60), road_x1 - road_x0)
        scale_max = max(2.0, float(int(max(v for _n, v, _k in self._lanes) * 1.12) + 1))
        height = top + lane_h * len(self._lanes) + S(30)
        if int(float(self.cget("height"))) != height:
            self.configure(height=height)

        def x_of(value: float) -> float:
            return road_x0 + road_w * min(value, scale_max) / scale_max

        bottom = top + lane_h * len(self._lanes)
        for tick in range(0, int(scale_max) + 1):
            x = x_of(tick)
            self.create_line(x, top - S(4), x, bottom, fill=P["grid"])
            self.create_text(x, bottom + S(12), text="%dx" % tick, fill=P["faint"], font=F["small"])
        for index, (name, value, kind) in enumerate(self._lanes):
            y = top + index * lane_h + lane_h / 2
            colour = {"best": P["ok"], "ref": P["ref_bar"]}.get(kind, P["seal_bar"])
            text_colour = P["faint"] if kind == "ref" else (P["ink"] if kind == "best" else P["soft"])
            self.create_text(pad_x, y, text=name, anchor="w", fill=text_colour,
                             font=F["body_b"] if kind == "best" else F["body"])
            self.create_rectangle(road_x0, y - S(8), x_of(value), y + S(8), fill=colour, outline="")
            self.create_text(width - pad_x, y, text="%.2fx" % value, anchor="e",
                             fill=P["ok"] if kind == "best" else text_colour, font=F["lane"])
        x_one = x_of(1.0)
        self.create_line(x_one, top - S(6), x_one, bottom + S(2), fill=P["ink"], width=S(2))


class Mark(tk.Canvas):
    """Round status mark (pass, fail, not applicable)."""

    def __init__(self, parent, bg: str = "panel"):
        size = S(22)
        super().__init__(parent, width=size, height=size, bg=P[bg], highlightthickness=0, bd=0)
        self._state = "idle"
        self._bg = bg
        _CANVASES.append(self)
        self.redraw()

    def set(self, state: str):
        self._state = state
        self.redraw()

    def redraw(self):
        self.delete("all")
        size = S(22)
        colour = {"pass": P["ok"], "fail": P["bad"], "na": P["faint"]}.get(self._state, P["rule"])
        self.create_oval(1, 1, size - 1, size - 1, fill=colour, outline="")
        glyph = {"pass": "✓", "fail": "✕", "na": "–"}.get(self._state, "")
        self.create_text(size / 2, size / 2, text=glyph, fill=P["on_seal"], font=F["mark"])


class ScrollPage(tk.Frame):
    """Vertically scrollable page; content goes in ``.inner``."""

    def __init__(self, parent):
        super().__init__(parent, bg=P["paper"])
        self.canvas = tk.Canvas(self, bg=P["paper"], highlightthickness=0, bd=0)
        self._bar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=self._bar.set)
        self._bar.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)
        self.inner = tk.Frame(self.canvas, bg=P["paper"])
        self._window = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.inner.bind("<Configure>", lambda _e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfigure(self._window, width=e.width))

    def scroll(self, units: int):
        if self.inner.winfo_height() > self.canvas.winfo_height():
            self.canvas.yview_scroll(units, "units")

    def to_top(self):
        self.canvas.yview_moveto(0)


class BackgroundTask:
    """Run ``fn(progress, cancel)`` on a worker thread; results return through a queue."""

    def __init__(self, widget: tk.Widget, fn, *, on_progress, on_done, on_error, on_cancel=None):
        self.cancel = threading.Event()
        self._queue: "queue.Queue[tuple]" = queue.Queue()
        self._widget = widget
        self._handlers = dict(progress=on_progress, done=on_done, error=on_error,
                              cancelled=on_cancel or (lambda: None))

        def progress(message: str, fraction: float) -> None:
            self._queue.put(("progress", message, fraction))

        def run():
            try:
                self._queue.put(("done", fn(progress, self.cancel)))
            except OperationCancelled:
                self._queue.put(("cancelled",))
            except Exception as exc:
                self._queue.put(("error", str(exc), traceback.format_exc()))

        threading.Thread(target=run, daemon=True).start()
        widget.after(100, self._poll)

    def _poll(self):
        finished = False
        latest = None
        try:
            while True:
                item = self._queue.get_nowait()
                if item[0] == "progress":
                    latest = item
                    continue
                if latest:
                    self._handlers["progress"](latest[1], latest[2])
                    latest = None
                if item[0] == "done":
                    self._handlers["done"](item[1])
                elif item[0] == "cancelled":
                    self._handlers["cancelled"]()
                else:
                    self._handlers["error"](item[1], item[2])
                finished = True
                break
        except queue.Empty:
            pass
        if latest:
            self._handlers["progress"](latest[1], latest[2])
        if not finished:
            self._widget.after(100, self._poll)


_CHILD_TASKS: List["ProcessTask"] = []


class ProcessTask:
    """Run ``target(*args, events, cancel)`` in a separate spawned process.

    Same handlers as BackgroundTask. The window's thread then shares neither the
    interpreter lock nor the process memory with the measurement, so redraws and
    progress updates cannot slow a timed pass.
    """

    def __init__(self, widget: tk.Widget, target, args: Sequence[Any], *, on_progress, on_done, on_error,
                 on_cancel=None):
        context = multiprocessing.get_context("spawn")
        self.cancel = context.Event()
        self._events = context.Queue()
        self._widget = widget
        self._handlers = dict(progress=on_progress, done=on_done, error=on_error,
                              cancelled=on_cancel or (lambda: None))
        self._finished = False
        # Not a daemon: the engine may start its own worker processes, which a daemon cannot.
        self._process = context.Process(target=target, args=tuple(args) + (self._events, self.cancel),
                                        name="blake3-benchmark", daemon=False)
        self._process.start()
        _CHILD_TASKS.append(self)
        widget.after(150, self._poll)

    def _take(self, timeout: float = 0.0) -> Optional[tuple]:
        try:
            return self._events.get(timeout=timeout) if timeout else self._events.get_nowait()
        except queue.Empty:
            return None

    def _finish(self, item: tuple) -> None:
        self._finished = True
        if self in _CHILD_TASKS:
            _CHILD_TASKS.remove(self)
        kind = item[0]
        if kind == "done":
            self._handlers["done"](item[1])
        elif kind == "cancelled":
            self._handlers["cancelled"]()
        else:
            self._handlers["error"](item[1], item[2])
        self._process.join(timeout=5)

    def _poll(self):
        if self._finished:
            return
        latest = None
        while True:
            item = self._take()
            if item is None:
                break
            if item[0] == "progress":
                latest = item
                continue
            if latest:
                self._handlers["progress"](latest[1], latest[2])
            self._finish(item)
            return
        if latest:
            self._handlers["progress"](latest[1], latest[2])
        if not self._process.is_alive():
            item = self._take(timeout=1.0)          # the last message may still be in the pipe
            while item is not None and item[0] == "progress":
                item = self._take(timeout=0.2)
            self._finish(item or ("error", "The benchmark process stopped unexpectedly (exit code %s)."
                                  % self._process.exitcode, "exit code %s" % self._process.exitcode))
            return
        self._widget.after(150, self._poll)

    def terminate(self) -> None:
        self.cancel.set()
        if self._process.is_alive():
            self._process.terminate()
            self._process.join(timeout=3)
        if self in _CHILD_TASKS:
            _CHILD_TASKS.remove(self)


# ─────────────────────────────────────────────────────────────────────────────
# Page base
# ─────────────────────────────────────────────────────────────────────────────

class Page(tk.Frame):
    title = ""
    subtitle = ""

    def __init__(self, parent, app: "Blake3App", tabs: Optional[Sequence[Tuple[str, str]]] = None):
        super().__init__(parent, bg=P["paper"])
        self.app = app
        self.busy = False
        self.scroller = ScrollPage(self)
        self.scroller.pack(fill="both", expand=True)
        self.head = frame(self.scroller.inner, bg="paper")
        self.head.pack(fill="x")
        label(self.head, self.title, fg="ink", bg="paper", font="title").pack(anchor="w")
        self.lead = WrapLabel(self.head, self.subtitle, fg="muted", bg="paper", font="body")
        self.lead.pack(fill="x", pady=(S(4), 0))
        self.tabs = None
        if tabs:
            self.tabs = TabBar(self.head, tabs, self.on_tab)
            self.tabs.pack(fill="x", pady=(S(18), 0))
        self.body = frame(self.scroller.inner, bg="paper")
        self.body.pack(fill="both", expand=True)
        self.scroller.inner.bind("<Configure>", self._margins, add="+")
        self._margin = None
        self._margins()

    def _margins(self, _event=None):
        width = self.scroller.canvas.winfo_width() or 1200
        margin = S(36) if width >= S(1000) else (S(24) if width >= S(640) else S(14))
        if margin == self._margin:
            return
        self._margin = margin
        self.head.pack_configure(padx=margin, pady=(S(24), 0))
        self.body.pack_configure(padx=margin, pady=(S(20), S(30)))

    def on_tab(self, key: str) -> None:
        pass

    def scroll_to(self, widget: tk.Widget) -> None:
        """Scroll the page so the widget's top is in view."""
        try:
            self.update_idletasks()
            inner = self.scroller.inner
            top = widget.winfo_rooty() - inner.winfo_rooty()
            height = max(1, inner.winfo_height())
            self.scroller.canvas.yview_moveto(max(0.0, min(1.0, (top - S(12)) / height)))
        except (tk.TclError, AttributeError):
            pass

    def status(self, text: str) -> None:
        self.app.status_var.set(text)

    def guard_busy(self) -> bool:
        if self.busy:
            messagebox.showinfo("Busy", "Wait for the current task to finish, or cancel it.")
            return True
        return False

    def report_error(self, message: str, trace: str) -> None:
        print(trace, file=sys.stderr)
        messagebox.showerror("Error", message)


# ─────────────────────────────────────────────────────────────────────────────
# Hash files
# ─────────────────────────────────────────────────────────────────────────────

def confirm_remove(paths: Sequence[str], records: Optional[Dict[str, Any]] = None) -> bool:
    """Ask before files are taken out of a list."""
    names = [os.path.basename(str(p).split(disk_image.SEPARATOR)[-1]) for p in paths]
    hashed = bool(records) and any(p in records for p in paths)
    if len(names) == 1:
        question = "Remove %s from the list?" % names[0]
    else:
        question = "Remove these %d files from the list?\n\n%s" % (
            len(names), "\n".join(names[:8]) + ("\n…" if len(names) > 8 else ""))
    if hashed:
        question += "\n\nIts hash is removed too." if len(names) == 1 else "\n\nTheir hashes are removed too."
    return messagebox.askyesno("Remove from the list?", question, icon="warning")


class HashPage(Page):
    title = "Hash files"
    subtitle = ("Hash evidence files with the Optimized BLAKE3 engine.")
    _EXTRAS = (("blake3_standard", "Standard BLAKE3"), ("sha256", "SHA-256"), ("md5", "MD5"))

    def __init__(self, parent, app):
        super().__init__(parent, app)
        self._paths: List[str] = []
        self._path_set: set = set()
        self._sizes: Dict[str, int] = {}
        self._shown: set = set()
        self._image_rows: set = set()
        self._records: Dict[str, Dict[str, Any]] = {}
        self._report: Optional[Dict[str, Any]] = None
        self._task: Optional[BackgroundTask] = None
        self._names: Dict[str, str] = {}
        self._hashing_row: Optional[str] = None
        self._hidden_inside = 0
        self._runs: List[Dict[str, Any]] = []          # one entry per Hash evidence run
        self._contents_done: set = set()                # disk images whose inside files were hashed
        self._image_info: Dict[str, Dict[str, Any]] = {}  # latest summary of each disk image

        # Intake
        intake = Panel(self.body)
        top = frame(intake)
        top.pack(fill="x", padx=S(20), pady=(S(18), S(16)))
        self._split = top
        self._count = frame(top)
        self._count_big = label(self._count, "No files yet", fg="ink", font="num")
        self._count_big.pack(side="left")
        self._count_rest = label(self._count, "", fg="muted", font="num")
        self._count_rest.pack(side="left", padx=(S(6), 0))
        self._detail = WrapLabel(top, "Add files or a folder. Subfolders and disk images are included.",
                                 fg="muted", font="small")
        self._actions = frame(top)
        Btn(self._actions, "Clear list", self._clear, kind="link").pack(side="right")
        self._add_btn = AddButton(self._actions, self._add_files, self._add_folder)
        self._add_btn.pack(side="right", padx=(0, S(10)))
        top.columnconfigure(0, weight=1)
        self._split_narrow: Optional[bool] = None
        top.bind("<Configure>", lambda e: self._layout_intake(e.width), add="+")
        self._layout_intake(900)

        hline(intake, "rule2").pack(fill="x")
        choices = Flow(intake, gap=22)
        choices.pack(fill="x", padx=S(20), pady=S(12))
        choices.add(label(choices, "Also compute", fg="muted", font="body"))
        self._extra_vars: Dict[str, tk.BooleanVar] = {}
        for key, name in self._EXTRAS:
            var = tk.BooleanVar(value=key in ("blake3_standard",))
            self._extra_vars[key] = var
            choices.add(self._check(choices, name, var))
        self._inside = tk.BooleanVar(value=True)
        ready, detail = disk_image.available()
        inside_box = self._check(choices, "Files inside disk images", self._inside)
        choices.add(inside_box)
        if not ready:
            self._inside.set(False)
            inside_box.configure(state="disabled")
            Tooltip(inside_box, lambda _e: detail)
        for var in list(self._extra_vars.values()) + [self._inside]:
            var.trace_add("write", lambda *_a: self._choices_changed())

        launch = frame(intake, bg="well")
        launch.pack(fill="x")
        hline(launch).pack(fill="x")
        row = frame(launch, bg="well")
        row.pack(fill="x", padx=S(20), pady=S(13))
        self._go = Btn(row, "Hash evidence", self._start, kind="go", size="lg", bg="well")
        self._go.pack(side="left")
        self._cancel = Btn(row, "Cancel", self._cancel_task, bg="well")
        self._meter = Meter(row)
        self._meter.pack(side="left", fill="x", expand=True, padx=(S(18), 0))
        self._meter.set("Ready when you are.", 0.0)

        # Verdict and notes
        self._verdict = VerdictBand(self.body)
        self._notes = frame(self.body, bg="paper")
        self._notes_text = WrapLabel(self._notes, "", fg="soft", bg="paper", font="small")
        self._notes_text.pack(fill="x")

        # Time by algorithm
        self._algo_panel = Panel(self.body)
        self._algo_head = PanelHeader(self._algo_panel, "Time by algorithm", "")
        self._algo = DataTable(self._algo_panel, [("name", "Algorithm", 1.4, 160, "w"),
                                                  ("time", "Total time", 0.9, 100, "e"),
                                                  ("rate", "Throughput", 0.9, 110, "e"),
                                                  ("vs", "Compared with Optimized BLAKE3", 1.6, 220, "w")], height=4)
        self._algo.pack(fill="x")
        self._algo_note = NoteRow(self._algo_panel, "")
        self._algo_note.pack(fill="x")
        self._algo_panel.pack_forget()

        # Results: the file list on the left, the selected file on the right
        results = Panel(self.body)
        self._results = results
        header = PanelHeader(results, "Files", "Select a file to see its hashes. Click ✕ to remove a file.")
        self._save_btn = Btn(header.tools, "Save hash list", self._save, kind="go")
        self._save_btn.pack(side="right")
        self._copy_btn = Btn(header.tools, "Copy hashes", self._copy_all)
        self._copy_btn.pack(side="right", padx=(0, S(8)))
        self._limit = NoteRow(results)
        self._split_body = frame(results)
        self._split_body.pack(fill="x")
        self._list_side = frame(self._split_body)
        self._table = DataTable(self._list_side, [("name", "File", 3.0, 200, "w"), ("size", "Size", 0.7, 80, "e"),
                                                  ("status", "Status", 0.7, 80, "w"), ("x", "", 0.0, 34, "center")],
                                height=14, select="extended")
        self._table.pack(fill="both", expand=True)
        self._table.tree.bind("<<TreeviewSelect>>", self._on_select)
        self._table.tree.bind("<ButtonRelease-1>", self._row_click, add="+")
        self._table.tree.bind("<Double-1>", lambda _e: self._copy("blake3"))
        self._menu = tk.Menu(self, tearoff=0)
        self._menu.add_command(label="Copy Optimized BLAKE3 hash", command=lambda: self._copy("blake3"))
        self._menu.add_command(label="Copy file path", command=lambda: self._copy("path"))
        self._menu.add_separator()
        self._menu.add_command(label="Remove from list", command=self._remove)
        self._table.tree.bind("<Button-3>", self._popup)
        self._table.tree.bind("<Delete>", lambda _e: self._remove())
        self._table.tree.bind("<BackSpace>", lambda _e: self._remove())
        self._divider = tk.Frame(self._split_body, bg=P["rule"], width=1)

        self._inspect = frame(self._split_body, bg="well")
        inner = frame(self._inspect, bg="well")
        inner.pack(fill="both", expand=True, padx=S(20), pady=(S(16), S(16)))
        label(inner, "Selected file", fg="muted", bg="well", font="small").pack(anchor="w")
        self._sel_name = WrapLabel(inner, "Nothing selected", fg="ink", bg="well", font="h2")
        self._sel_name.pack(fill="x", pady=(S(2), 0))
        self._sel_where = WrapLabel(inner, "Hash some files, then select one to see its details.",
                                    fg="muted", bg="well", font="small")
        self._sel_where.pack(fill="x", pady=(S(4), S(12)))
        self._digests = frame(inner, bg="well")
        self._digests.pack(fill="x")
        self._digests.columnconfigure(0, weight=1)
        self._detail_narrow: Optional[bool] = None
        self._split_body.bind("<Configure>", lambda e: self._layout_split(e.width), add="+")
        self._layout_split(1200)
        self._saved = NoteRow(results)
        self._refresh_count()

    # layout helpers
    def _check(self, parent, text: str, var: tk.BooleanVar) -> tk.Checkbutton:
        return tk.Checkbutton(parent, text=text, variable=var, bg=P["panel"], fg=P["soft"],
                              activebackground=P["panel"], activeforeground=P["ink"], selectcolor=P["field"],
                              disabledforeground=P["faint"],
                              font=F["body"], highlightthickness=0, bd=0, cursor="hand2")

    def _layout_intake(self, width: int):
        narrow = width < S(720)
        if narrow == self._split_narrow:
            return
        self._split_narrow = narrow
        self._count.grid(row=0, column=0, sticky="w")
        self._detail.grid(row=1, column=0, sticky="ew", pady=(S(3), 0))
        if narrow:
            self._actions.grid(row=2, column=0, sticky="e", pady=(S(12), 0))
        else:
            self._actions.grid(row=0, column=1, rowspan=2, sticky="ne", padx=(S(16), 0))

    def _layout_split(self, width: int):
        narrow = width < S(860)
        if narrow == self._detail_narrow:
            return
        self._detail_narrow = narrow
        for widget in (self._list_side, self._divider, self._inspect):
            widget.grid_forget()
        if narrow:
            self._split_body.columnconfigure(0, weight=1, uniform="")
            self._split_body.columnconfigure(2, weight=0, uniform="")
            self._list_side.grid(row=0, column=0, sticky="nsew")
            self._inspect.grid(row=1, column=0, sticky="nsew")
        else:
            self._split_body.columnconfigure(0, weight=11, uniform="split")
            self._split_body.columnconfigure(2, weight=9, uniform="split")
            self._list_side.grid(row=0, column=0, sticky="nsew")
            self._divider.grid(row=0, column=1, sticky="ns")
            self._inspect.grid(row=0, column=2, sticky="nsew")

    def _row_click(self, event):
        """A click on the ✕ of a row removes that file."""
        tree = self._table.tree
        if tree.identify_region(event.x, event.y) != "cell":
            return
        column = tree.identify_column(event.x)
        try:
            key = self._table._visible()[int(column.replace("#", "")) - 1]
        except (ValueError, IndexError):
            return
        row = tree.identify_row(event.y)
        if key == "x" and row and row in self._path_set:
            self._remove({row})

    def _copy_all(self):
        """Every file and its hashes as tab-separated lines, ready to paste into a sheet or a document."""
        if not self._report:
            messagebox.showinfo("Nothing to copy", "Hash some files first.")
            return
        rows = hash_list_rows(self._report)
        self.clipboard_clear()
        self.clipboard_append("\n".join("\t".join(str(v) for v in row) for row in rows))
        self.status("Copied the hashes of %s to the clipboard" % plural(len(rows) - 1, "file"))
        self.app.toast("Copied %s with their hashes. Paste them anywhere with Ctrl+V." % plural(len(rows) - 1, "file"))

    def _refresh_count(self):
        if self._paths:
            images = sum(1 for p in self._paths if p.lower().endswith(disk_image.IMAGE_EXTENSIONS))
            ready = [p for p in self._paths if not self._is_done(p)]
            done = len(self._paths) - len(ready)
            if self.busy:
                running = len(getattr(self, "_run_paths", ()) or self._paths)
                big, rest = plural(running, "file"), "being hashed"
                done = len(self._paths) - running
            elif ready:
                big, rest = plural(len(ready), "file"), "ready to hash"
            else:
                big, rest = plural(len(self._paths), "file"), "hashed"
            self._count_big.configure(text=big)
            self._count_rest.configure(text=rest)
            self._detail.configure(text="%s in total%s.%s" % (
                format_size(sum(self._sizes.values())),
                ", including %s" % plural(images, "disk image") if images else "",
                " %s already hashed." % fmt_count(done) if done and (ready or self.busy) else ""))
        else:
            self._count_big.configure(text="No files yet")
            self._count_rest.configure(text="")
            self._detail.configure(text="Add files or a folder. Subfolders and disk images are included.")
        hidden = len(self._paths) - len(self._shown)
        hidden_inside = getattr(self, "_hidden_inside", 0)
        lines = []
        if hidden > 0:
            lines.append("The table shows the first %s of %s selected files." % (
                fmt_count(len(self._shown)), fmt_count(len(self._paths))))
        if hidden_inside > 0:
            lines.append("It shows %s of the %s files inside disk images; files with a problem are always shown." % (
                fmt_count(len(self._image_rows)), fmt_count(len(self._image_rows) + hidden_inside)))
        if lines:
            self._limit.text.configure(text=" ".join(lines) + " Every file is hashed and included in the saved "
                                                              "hash list and the report.")
            self._limit.pack(fill="x", before=self._split_body)
        else:
            self._limit.pack_forget()

    def _choices(self) -> Tuple[List[str], bool]:
        return [k for k, var in self._extra_vars.items() if var.get()], bool(self._inside.get())

    def _is_done(self, path: str) -> bool:
        """Hashed successfully. A Done file stays Done; files with an error are tried again."""
        record = self._records.get(path)
        return bool(record) and record["status"] == "ok"

    def _missing(self, path: str) -> List[str]:
        """What a Done file lacks for the choices made now (an algorithm, or the files inside an image)."""
        record = self._records.get(path)
        if not record or record["status"] != "ok":
            return []
        extras, inside = self._choices()
        labels = dict(self._EXTRAS)
        missing = [labels[a] for a in extras if not record.get(a)]
        if inside and disk_image.is_disk_image(path) and path not in self._contents_done:
            missing.append("the files inside the disk image")
        return missing

    def _choices_changed(self):
        if not self.busy:
            self._refresh_count()

    # file list
    def _row_values(self, record: Dict[str, Any]) -> List[str]:
        name = record.get("name", "")
        if record.get("inside_image"):
            name = "    ↳ " + record.get("inner_path", name) + (
                "  (deleted)" if record.get("kind") == "deleted file" else "")
        status = {"ok": "Done", "error": "Error", "ready": "Ready", "waiting": "Queued"}.get(
            record["status"], record["status"])
        if record["status"] == "ok" and record.get("matches_standard") is False:
            status = "MISMATCH"
        removable = not record.get("inside_image")
        return [name, format_size(record.get("size_bytes", 0)), status, "✕" if removable else ""]

    def _add(self, paths):
        added = 0
        for path in paths:
            path = str(Path(path).resolve())
            if path in self._path_set or not os.path.isfile(path):
                continue
            size = os.path.getsize(path)
            self._paths.append(path)
            self._path_set.add(path)
            self._sizes[path] = size
            if len(self._shown) < DISPLAY_LIMIT:
                kind = "  (disk image)" if path.lower().endswith(disk_image.IMAGE_EXTENSIONS) else ""
                self._table.add(self._row_values({"name": os.path.basename(path) + kind, "size_bytes": size,
                                                  "status": "ready"}), ("pending",), iid=path)
                self._shown.add(path)
            added += 1
        self._refresh_count()
        if added:
            self.status("%s added" % plural(added, "file"))
            if self._records and not self.busy:
                self._meter.set("%s added. Hash evidence hashes only the files marked Ready." % plural(added, "file"),
                                0.0)

    def _add_files(self):
        if not self.busy:
            self._add(filedialog.askopenfilenames(title="Select evidence files"))

    def _add_folder(self):
        if self.busy:
            return
        folder = filedialog.askdirectory(title="Select a folder (subfolders are included)")
        if folder:
            self._add(str(p) for p in sorted(Path(folder).rglob("*")) if p.is_file())

    def _remove(self, rows: Optional[set] = None):
        if self.busy:
            self.status("Wait for hashing to finish before removing files")
            return
        selected = set(rows) if rows else {r for r in self._table.tree.selection() if r in self._path_set}
        if not selected:
            self.status("Click ✕ on a row to remove that file")
            return
        if not confirm_remove(sorted(selected), self._records):
            return
        self._paths = [p for p in self._paths if p not in selected]
        selected |= {row for row in self._image_rows if row.split(disk_image.SEPARATOR, 1)[0] in selected}
        for iid in selected:
            self._path_set.discard(iid)
            self._sizes.pop(iid, None)
            self._shown.discard(iid)
            self._image_rows.discard(iid)
            self._records.pop(iid, None)
            self._contents_done.discard(iid)
            if self._table.tree.exists(iid):
                self._table.tree.delete(iid)
        for path in [k for k, rec in self._records.items() if rec.get("inside_image") in selected]:
            self._records.pop(path, None)
        for run in self._runs:
            if run["paths"] & selected:
                run["stale"] = True   # its times include files that are no longer in the list
        self._hidden_inside = sum(1 for r in self._records.values()
                                  if r.get("inside_image") and r["path"] not in self._image_rows)
        if self._report is not None:
            self._report = self._merged_report()
            if self._report["files"]:
                self._show_summary(self._report)
            else:
                self._report = None
                for widget in (self._verdict, self._notes, self._algo_panel):
                    widget.pack_forget()
        self.status("%s removed from the list" % plural(len([p for p in selected if not disk_image.SEPARATOR in p]),
                                                         "file"))
        self._show_record(None)
        self._refresh_count()

    def _clear(self):
        if self.busy:
            return
        if self._paths and not messagebox.askyesno(
                "Clear the list?", "Remove all %s from the list?%s" % (
                    plural(len(self._paths), "file"),
                    "\n\nTheir hashes are removed too. Save the hash list first if you need it."
                    if self._records else ""), icon="warning"):
            return
        self._paths.clear()
        self._path_set.clear()
        self._sizes.clear()
        self._shown.clear()
        self._image_rows.clear()
        self._records.clear()
        self._runs.clear()
        self._hidden_inside = 0
        self._contents_done.clear()
        self._image_info.clear()
        self._report = None
        self._table.clear()
        self._verdict.pack_forget()
        self._notes.pack_forget()
        self._algo_panel.pack_forget()
        self._saved.pack_forget()
        self._meter.set("Ready when you are.", 0.0)
        self._show_record(None)
        self._refresh_count()

    # hashing
    def _start(self):
        if self.guard_busy():
            return
        if not self._paths:
            messagebox.showinfo("Nothing to hash", "Add files or a folder first.")
            return
        extras, inside = self._choices()
        paths = [p for p in self._paths if not self._is_done(p)]
        if not paths:
            missing = [p for p in self._paths if self._missing(p)]
            if not missing:
                messagebox.showinfo("Nothing new to hash", "Every file in the list is already hashed. Add more "
                                    "files to hash them.")
                return
            wanted = sorted({item for p in missing for item in self._missing(p)})
            if not messagebox.askyesno(
                    "Add the new choices?",
                    "Every file is already hashed. %s hashed without %s.\n\nHash %s again to add it?" % (
                        plural(len(missing), "file was", "files were"), " and ".join(wanted),
                        "it" if len(missing) == 1 else "them")):
                return
            paths = missing
        pool = self.app.worker_pool
        self.busy = True
        self._go.set_enabled(False)
        tree = self._table.tree
        todo = set(paths)
        for iid in [i for i in self._image_rows if i.split(disk_image.SEPARATOR, 1)[0] in todo]:
            if tree.exists(iid):
                tree.delete(iid)
            self._image_rows.discard(iid)
        for key in [k for k, rec in self._records.items() if rec.get("inside_image") in todo]:
            self._records.pop(key, None)
        self._names = {}
        for path in paths:
            self._names.setdefault(os.path.basename(path), path)
        self._hashing_row = None
        for path in paths:
            if tree.exists(path):
                tree.set(path, "status", "Queued")
                keep = tuple(t for t in tree.item(path, "tags") if t in ("odd", "even"))
                tree.item(path, tags=("pending",) + keep)
        self._run_paths = todo
        self._run_inside = inside
        self._refresh_count()

        # Share of the progress bar for the main hashing; the rest is the timing on a sample,
        # which runs only when the files cannot stay in memory.
        passes = 1 + len(extras)
        data = sum(self._sizes.get(p, 0) for p in paths)
        free = available_memory_bytes() or 0
        share = 1.0
        if extras and free and data > free // 2:
            sample = min(data, max(32 * MIB, min(SAMPLE_LIMIT, free // 4)))
            share = data * passes / float(data * passes + sample * (passes + 1))

        def job(progress, cancel):
            report = disk_image.hash_with_image_contents(
                paths, extra_algorithms=extras, include_contents=inside, pool=pool,
                progress=lambda m, f: progress(m, f * share), cancel=cancel)
            started = time.perf_counter()
            if extras and not cancel.is_set():
                try:
                    report["sample_timing"] = time_on_sample(
                        report, extras, pool=pool, cancel=cancel,
                        progress=lambda m, f: progress(m, share + (1 - share) * f))
                except OperationCancelled:
                    raise
                except Exception as exc:   # the hashes are kept; only the sample timing is missing
                    report["sample_error"] = str(exc)
            report["sample_seconds"] = round(time.perf_counter() - started, 3)
            return report

        self._task = BackgroundTask(
            self, job,
            on_progress=self._hash_progress, on_done=self._done,
            on_error=self._error, on_cancel=self._cancelled)
        self._cancel.pack(side="right", padx=(S(14), 0))
        self._meter.start("Hashing %s" % plural(len(paths), "file"))
        self.status("Hashing %s" % plural(len(paths), "file"))

    def _hash_progress(self, message: str, fraction: float):
        text = clean_progress(message)
        self._meter.progress(text, fraction)
        # Mark the row of the file named in the message as the one being hashed.
        found = re.search(r"(?:Hashing|Hashed|hashing|of|into cache:? reading)\s+(.+?)(?:,|$)", text)
        path = self._names.get(found.group(1).strip()) if found else None
        if path is None and found:
            path = self._names.get(os.path.basename(found.group(1).strip()))
        if path is None or path == self._hashing_row:
            return
        tree = self._table.tree
        if self._hashing_row and tree.exists(self._hashing_row):
            tree.set(self._hashing_row, "status", "Queued")
        if tree.exists(path):
            tree.set(path, "status", "Hashing")
        self._hashing_row = path

    def _cancel_task(self):
        if self._task is not None:
            self._task.cancel.set()
            self._cancel.set_enabled(False)
            self._meter.set("Cancelling after the current file", None)

    def _end_task(self):
        self.busy = False
        self._task = None
        self._go.set_enabled(True)
        self._cancel.set_enabled(True)
        self._cancel.pack_forget()

    def _done(self, report):
        self._end_task()
        if report.get("worker_pool_failed"):
            self.app.reset_worker_pool()
        for run in self._runs:
            if run["paths"] & self._run_paths:
                run["stale"] = True   # these files were hashed again in this run
        self._runs.append({"report": report, "paths": set(self._run_paths), "stale": False,
                           "elapsed_ms": self._meter.elapsed_ms()})
        for record in report["files"]:
            self._records[record["path"]] = record
        for image in report.get("disk_images", []):
            self._image_info[image["image"]] = image
            if not image.get("error"):
                self._contents_done.add(image["image"])
        self._report = self._merged_report()
        positions: Dict[str, int] = {}
        tree = self._table.tree
        room = DISPLAY_LIMIT - len(self._shown) - len(self._image_rows)
        for record in report["files"]:
            ok = record["status"] == "ok" and record.get("matches_standard") is not False
            tags = ("strong",) if ok else ("bad",)
            path = record["path"]
            if path in self._shown:
                tree.item(path, values=self._row_values(record))
                keep = tuple(t for t in tree.item(path, "tags") if t in ("odd", "even"))
                tree.item(path, tags=tags + keep)
            elif record.get("inside_image") in self._shown and (room > 0 or not ok):
                # Rows for files inside an image, up to the display limit; problems are always shown.
                parent = record["inside_image"]
                positions[parent] = positions.get(parent, tree.index(parent)) + 1
                self._table.add(self._row_values(record), tags, iid=path, index=positions[parent])
                self._image_rows.add(path)
                room -= 1
        self._hidden_inside = sum(1 for r in self._records.values()
                                  if r.get("inside_image") and r["path"] not in self._image_rows)
        self._show_summary(self._report)
        new = [p for p in self._paths if p in self._run_paths]
        if new and self._table.tree.exists(new[0]):
            self._table.tree.selection_set(new[0])
            self._table.tree.see(new[0])
        self._meter.finish("Done: %s hashed" % plural(report["ok_count"], "file") + (
            ", %s not readable" % fmt_count(report["error_count"]) if report["error_count"] else ""), "ok")
        self._refresh_count()
        self.status("Hashing complete")

    def _merged_report(self) -> Dict[str, Any]:
        """One report for every file in the list, built from all runs.

        Hashes come from each file's latest run. Times add up the runs whose files are all still
        in the list and were not hashed again later, for the algorithms every such run computed.
        """
        latest = self._runs[-1]["report"] if self._runs else {}
        inside_of: Dict[str, List[Dict[str, Any]]] = {}
        for record in self._records.values():
            if record.get("inside_image"):
                inside_of.setdefault(record["inside_image"], []).append(record)
        files: List[Dict[str, Any]] = []
        for path in self._paths:
            record = self._records.get(path)
            if record:
                files.append(record)
                files.extend(inside_of.get(path, ()))
        timed = [run for run in self._runs if not run["stale"]]

        def summed(key: str) -> Dict[str, float]:
            tables = [run["report"].get(key) or {} for run in timed]
            tables = [t for t in tables if t]
            if not tables:
                return {}
            common = set(tables[0]).intersection(*tables[1:])
            return {k: round(sum(t[k] for t in tables), 4) for k in tables[0] if k in common}

        timed_paths = set().union(*(run["paths"] for run in timed)) if timed else set()
        ok = [r for r in files if r["status"] == "ok"]
        selected_timed = [r for r in ok if not r.get("inside_image") and r["path"] in timed_paths]
        blake3_seconds = sum(run["report"].get("blake3_seconds", 0.0) for run in timed)
        compared = [r for r in files if "matches_standard" in r]
        comparison = None
        if compared:
            comparison = {"files_compared": len(compared),
                          "identical_digests": sum(1 for r in compared if r["matches_standard"]),
                          "storage_bound": any((run["report"].get("standard_comparison") or {}).get("storage_bound")
                                               for run in timed)}
        labels: Dict[str, str] = {}
        for run in self._runs:
            labels.update(run["report"].get("algorithm_labels", {}))
        extras, _inside = self._choices()
        merged = dict(latest)
        merged.update(
            files=files, file_count=len(files), ok_count=len(ok), error_count=len(files) - len(ok),
            total_bytes=sum(r.get("size_bytes", 0) for r in ok),
            algorithms=["blake3"] + [a for a in extras if any(r.get(a) for r in ok)],
            algorithm_labels=labels, standard_comparison=comparison,
            algorithm_seconds=summed("algorithm_seconds"),
            image_algorithm_seconds=summed("image_algorithm_seconds"),
            blake3_seconds=round(blake3_seconds, 4),
            blake3_throughput_mib_s=(sum(r.get("size_bytes", 0) for r in selected_timed) / MIB / blake3_seconds
                                     if blake3_seconds else 0.0),
            image_contents_seconds=round(sum(run["report"].get("image_contents_seconds") or 0.0
                                             for run in timed), 4),
            disk_images=[self._image_info[p] for p in self._paths if p in self._image_info],
            timed_paths=sorted(timed_paths),
            sample_timing=self._merged_sample(timed),
            run_ms=sum(run.get("elapsed_ms", 0.0) for run in timed))
        return merged

    @staticmethod
    def _merged_sample(timed: Sequence[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """Sample timings add up only when every counted run was timed on a sample."""
        samples = [run["report"].get("sample_timing") for run in timed]
        if not samples or not all(samples):
            return None
        common = set(samples[0]["seconds"]).intersection(*(x["seconds"] for x in samples[1:]))
        return {"seconds": {k: round(sum(x["seconds"][k] for x in samples), 4) for k in samples[0]["seconds"]
                            if k in common},
                "files": sum(x["files"] for x in samples), "bytes": sum(x["bytes"] for x in samples),
                "inside": samples[-1]["inside"], "full_files": sum(x["full_files"] for x in samples),
                "full_bytes": sum(x["full_bytes"] for x in samples)}

    def _show_summary(self, report: Dict[str, Any]):
        errors = report["error_count"]
        comparison = report.get("standard_comparison")
        mismatched = 0
        if comparison:
            mismatched = comparison["files_compared"] - comparison["identical_digests"]
        failed = [r for r in report["files"] if r["status"] != "ok"]
        named = "; ".join("%s (%s)" % (r.get("inner_path") or r.get("name", ""), r.get("error") or "unreadable")
                          for r in failed[:2]) + ("; and %s more" % fmt_count(len(failed) - 2) if len(failed) > 2 else "")
        if mismatched:
            word, tone = "FAIL", "bad"
            sentence = ("%s gave different Optimized and Standard BLAKE3 hashes. Treat these results as "
                        "invalid and run the correctness checks." % plural(mismatched, "file"))
        elif errors:
            word, tone = "PASS", "ok"
            sentence = ("Every readable file was hashed%s. Note: %s could not be read and %s not hashed: %s. "
                        "%s marked Error in the list below." % (
                            ", and each Optimized BLAKE3 hash is identical to Standard BLAKE3" if comparison else "",
                            plural(errors, "file"), "was" if errors == 1 else "were", named,
                            "It is" if errors == 1 else "They are"))
        elif comparison:
            word, tone = "PASS", "ok"
            sentence = "Every file was hashed, and each Optimized BLAKE3 hash is identical to Standard BLAKE3."
        else:
            word, tone = "COMPLETE", "seal"
            sentence = "Every file was hashed with Optimized BLAKE3."
        files = report["files"]
        selected = [r for r in files if not r.get("inside_image")]
        inside = [r for r in files if r.get("inside_image")]
        figures: List[Tuple[str, str, Optional[str]]] = [
            ("%s of %s" % (fmt_count(report["ok_count"]), fmt_count(report["file_count"])) if errors
             else fmt_count(report["ok_count"]),
             "files hashed" + (", %s not readable" % fmt_count(errors) if errors else ""), None),
            (plural(len(selected), "file"),
             "%s selected" % format_size(sum(r.get("size_bytes", 0) for r in selected)), None),
        ]
        images = [i for i in report.get("disk_images", []) if not i.get("error")]
        if inside:
            figures.append((plural(len(inside), "file"), "%s inside %s" % (
                format_size(sum(r.get("size_bytes", 0) for r in inside)), plural(len(images), "disk image")), None))
        else:
            figures.append((fmt_rate(report.get("blake3_throughput_mib_s")), "Optimized BLAKE3 speed", None))
        total = algorithm_total(report)
        if total is not None:       # the sum of the times in the Time by algorithm table
            total_seconds, on_sample = total
            figures.append((fmt_duration_ms(total_seconds * 1000),
                            "total time, all passes" + (", on the sample" if on_sample else ""), None))
        else:
            figures.append((fmt_duration_ms(report.get("run_ms") or 0.0), "total time, all passes", None))
        self._verdict.set(word, tone, sentence, figures)
        self._verdict.pack(fill="x", pady=(0, S(18)), before=self._results)
        notes = []
        for image in report.get("disk_images", []):
            name = os.path.basename(image["image"])
            if image.get("error"):
                notes.append("%s: the files inside could not be read (%s)." % (name, image["error"]))
                continue
            systems = ", ".join(dict.fromkeys(fs["type"] for fs in image.get("file_systems", [])))
            parts = len(image.get("file_systems", []))
            notes.append("%s: %s%s of %s files inside hashed; Optimized BLAKE3 took %s." % (
                name, "%s, %s. " % (systems, plural(parts, "partition")) if systems else "",
                fmt_count(image.get("ok", 0)), fmt_count(image.get("files", 0)),
                fmt_duration_ms((image.get("algorithm_seconds") or {}).get("blake3", 0.0) * 1000)))
        if notes:
            self._notes_text.configure(text="\n".join(notes))
            self._notes.pack(fill="x", pady=(0, S(14)), before=self._results)
        else:
            self._notes.pack_forget()
        self._show_algorithm_times(report)

    def _show_algorithm_times(self, report: Dict[str, Any]):
        """Total time and throughput of every algorithm, as in the Autopsy report."""
        timing = algorithm_timing(report)
        if not timing:
            self._algo_panel.pack_forget()
            return
        seconds = timing["seconds"]
        keys = [k for k in ("blake3", "blake3_standard", "sha256", "md5") if k in seconds]
        base = seconds.get("blake3")
        self._algo.clear()
        for key in keys:
            value = seconds[key]
            rate = (timing["bytes"] / MIB / value) if value else None
            if key == "blake3":
                versus = "Reference"
            elif base and value:
                ratio = value / base
                versus = ("Same speed" if abs(ratio - 1) < 0.02 else
                          "Optimized BLAKE3 %.2fx faster" % ratio if ratio > 1 else
                          "Optimized BLAKE3 %.2fx slower" % (1 / ratio))
            else:
                versus = "N/A"
            self._algo.add([report["algorithm_labels"].get(key, key), fmt_duration_ms(value * 1000),
                            fmt_rate(rate), versus], ("strong",) if key == "blake3" else ())
        self._algo.set_height(len(keys))
        if timing.get("sample"):
            aside = "Timed on %s (%s) picked from %s (%s)" % (
                plural(timing["files"], "file"), format_size(timing["bytes"]),
                plural(timing["full_files"], "file"), format_size(timing["full_bytes"]))
        else:
            aside = "%s (%s, %s)" % (timing["source"], plural(timing["files"], "file"), format_size(timing["bytes"]))
        self._algo_head.aside.configure(text=aside)
        self._algo_head.aside.pack(side="left", fill="x", expand=True, padx=(S(12), 0), pady=(S(3), 0))
        where = "the files inside the disk images" if timing["inside"] else "the selected files"
        if timing.get("sample"):
            notes = ["All of %s (%s) cannot stay in memory, so timing them would mostly measure how fast they "
                     "can be read %s. Each algorithm was therefore timed on a random mix of small and large files "
                     "that fits in memory, through the same engine and processing rules, after an untimed read."
                     % (where, format_size(timing["full_bytes"]),
                        "out of the disk image" if timing["inside"] else "from the drive")]
        else:
            notes = ["Each algorithm hashed %s once, after an untimed read that puts them in memory." % where]
            if timing["inside"]:
                notes.append("As in Autopsy, the times cover the files inside the disk images, not the image "
                             "files themselves.")
            if timing["drive_bound"]:
                notes.append("These files cannot stay in memory, so every pass waited on reading them and the "
                             "times show the reading speed, not the hashing.")
        if report.get("sample_error"):
            notes.append("Timing on a sample that fits in memory could not run (%s)." % report["sample_error"])
        notes.append("For repeated trials with statistics, use the Performance page.")
        self._algo_note.text.configure(text=" ".join(notes))
        self._algo_panel.pack(fill="x", pady=(0, S(18)), before=self._results)

    def _cancelled(self):
        self._end_task()
        self._meter.set("Cancelled. No results were kept.", 0.0, tone="warn")
        for path in self._shown:
            if self._table.tree.exists(path) and self._table.tree.set(path, "status") in ("Queued", "Hashing"):
                self._table.tree.set(path, "status", "Ready")

    def _error(self, message, trace):
        self._end_task()
        self._meter.set("Failed: " + message, 0.0, tone="bad")
        self.report_error(message, trace)

    # inspector
    def _on_select(self, _event=None):
        selection = self._table.tree.selection()
        if selection:
            self._show_record(self._records.get(selection[0]), selection[0])

    def _show_record(self, record: Optional[Dict[str, Any]], iid: str = ""):
        for child in self._digests.winfo_children():
            child.destroy()
        if record is None:
            self._sel_name.configure(text=os.path.basename(iid.split(disk_image.SEPARATOR)[-1]) if iid
                                     else "Nothing selected")
            self._sel_where.configure(text="Not hashed yet." if iid else
                                      "Hash some files, then select one to see its details.")
            return
        name = record.get("inner_path") or record.get("name", "")
        self._sel_name.configure(text=os.path.basename(name) or name)
        where = record.get("folder") or os.path.dirname(record.get("path", ""))
        parts = [where]
        if record["status"] == "ok":
            if record.get("elapsed_ms") is not None:
                parts.append("hashed in %s" % fmt_duration_ms(record["elapsed_ms"]))
            if record.get("method"):
                parts.append(method_text(record))
        else:
            parts.append(record.get("error", "could not be hashed"))
        self._sel_where.configure(text=", ".join(p for p in parts if p))
        if record["status"] != "ok":
            return
        lines = [("Optimized BLAKE3", record.get("blake3", ""), None)]
        algorithms = (self._report or {}).get("algorithms", [])
        if "blake3_standard" in algorithms:
            match = record.get("matches_standard")
            lines.append(("Standard BLAKE3", record.get("blake3_standard", ""),
                          ("MATCH", "ok") if match else ("MISMATCH", "bad") if match is False else None))
        for key, text in (("sha256", "SHA-256"), ("md5", "MD5")):
            if key in algorithms:
                lines.append((text, record.get(key, ""), None))
        for index, (text, digest, tag) in enumerate(lines):
            head = frame(self._digests, bg="well")
            head.grid(row=index * 2, column=0, sticky="ew", pady=(S(8) if index else 0, S(2)))
            label(head, text, fg="muted", bg="well", font="small_b").pack(side="left")
            if tag:
                tk.Label(head, text=tag[0], bg=P[tag[1] + "_soft"], fg=P[tag[1]], font=F["small_b"],
                         padx=S(8), pady=S(1)).pack(side="left", padx=(S(8), 0))
            Btn(head, "Copy", lambda d=digest: self._copy_text(d), kind="link", size="sm", bg="well").pack(side="right")
            value = WrapLabel(self._digests, digest, fg="ink" if index == 0 else "text", bg="well",
                              font="mono_b" if index == 0 else "mono")
            value.grid(row=index * 2 + 1, column=0, sticky="ew")

    def _popup(self, event):
        row = self._table.tree.identify_row(event.y)
        if row:
            if row not in self._table.tree.selection():
                self._table.tree.selection_set(row)
            self._menu.tk_popup(event.x_root, event.y_root)

    def _copy(self, field: str):
        selection = self._table.tree.selection()
        if not selection:
            return
        if field == "path":
            self._copy_text(selection[0])
            return
        record = self._records.get(selection[0])
        self._copy_text(record.get(field, "") if record and record["status"] == "ok" else "")

    def _copy_text(self, value: str):
        if not value:
            self.status("Nothing to copy for this file yet")
            return
        self.clipboard_clear()
        self.clipboard_append(value)
        self.status("Copied to the clipboard")
        self.app.toast("Copied. Paste it anywhere with Ctrl+V.")

    # saving
    def _save(self):
        if not self._report:
            messagebox.showinfo("Nothing to save", "Hash some files first.")
            return
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        path = filedialog.asksaveasfilename(
            title="Save hash list", initialdir=str(RESULTS_DIR), defaultextension=".xlsx",
            initialfile="hash_list_%s.xlsx" % timestamp(), filetypes=[("Excel workbook", "*.xlsx")])
        if not path:
            return
        try:
            write_xlsx(path, "Hash list", hash_list_rows(self._report, all_hashes=True))
        except OSError as exc:
            messagebox.showerror("Could not save", "The hash list could not be saved: %s\n\nIf the file is open "
                                 "in Excel, close it and try again." % exc)
            return
        self.status("Hash list saved to %s" % path)
        self._meter.set("Hash list saved to %s" % os.path.basename(path), 1.0, tone="ok")


def hash_list_rows(report: Dict[str, Any], all_hashes: bool = False) -> List[List[Any]]:
    """Header plus one row per hashed file: its name, its path and its Optimized BLAKE3 hash.

    With all_hashes, also every other hash that was computed (SHA-256, MD5), except Standard
    BLAKE3, which is identical to Optimized BLAKE3.
    """
    extras: List[Tuple[str, str]] = []
    if all_hashes:
        ok = [r for r in report["files"] if r["status"] == "ok"]
        extras = [(key, name) for key, name in (("sha256", "SHA-256"), ("md5", "MD5"))
                  if any(r.get(key) for r in ok)]
    rows: List[List[Any]] = [["File name", "Path", "Hash value (BLAKE3)"]
                             + ["Hash value (%s)" % name for _key, name in extras]]
    for record in report["files"]:
        if record["status"] != "ok" or not record.get("blake3"):
            continue
        if record.get("inside_image"):
            name = os.path.basename(record.get("inner_path") or record.get("name", ""))
            path = "%s%s" % (record["inside_image"], record.get("inner_path", ""))
        else:
            name, path = record.get("name", ""), record.get("path", "")
        rows.append([name, path, record["blake3"]] + [record.get(key, "") for key, _name in extras])
    return rows


def write_xlsx(path: str, sheet: str, rows: Sequence[Sequence[Any]]) -> None:
    """A minimal Excel workbook (one sheet, bold header, frozen first row), with no extra packages."""
    import zipfile
    from xml.sax.saxutils import escape

    def column(index: int) -> str:
        name = ""
        index += 1
        while index:
            index, rest = divmod(index - 1, 26)
            name = chr(65 + rest) + name
        return name

    widths = [10] * max((len(r) for r in rows), default=1)
    lines = []
    for r_index, row in enumerate(rows, 1):
        cells = []
        for c_index, value in enumerate(row):
            ref = "%s%d" % (column(c_index), r_index)
            style = ' s="1"' if r_index == 1 else ""
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                cells.append('<c r="%s"%s><v>%s</v></c>' % (ref, style, value))
            else:
                text = escape(str(value)).replace("\x00", "")
                cells.append('<c r="%s" t="inlineStr"%s><is><t xml:space="preserve">%s</t></is></c>'
                             % (ref, style, text))
            widths[c_index] = min(80, max(widths[c_index], len(str(value)) + 2))
        lines.append('<row r="%d">%s</row>' % (r_index, "".join(cells)))
    cols = "".join('<col min="%d" max="%d" width="%d" customWidth="1"/>' % (i + 1, i + 1, w)
                   for i, w in enumerate(widths))
    sheet_xml = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                 '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                 '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" '
                 'state="frozen"/></sheetView></sheetViews><cols>%s</cols><sheetData>%s</sheetData></worksheet>'
                 % (cols, "".join(lines)))
    files = {
        "[Content_Types].xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.'
            'spreadsheetml.sheet.main+xml"/>'
            '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-'
            'officedocument.spreadsheetml.worksheet+xml"/>'
            '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.'
            'spreadsheetml.styles+xml"/></Types>',
        "_rels/.rels": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
            'officeDocument" Target="xl/workbook.xml"/></Relationships>',
        "xl/workbook.xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<sheets><sheet name="%s" sheetId="1" r:id="rId1"/></sheets></workbook>' % escape(sheet[:31]),
        "xl/_rels/workbook.xml.rels": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
            'worksheet" Target="worksheets/sheet1.xml"/>'
            '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
            'styles" Target="styles.xml"/></Relationships>',
        "xl/styles.xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font>'
            '<font><b/><sz val="11"/><name val="Calibri"/></font></fonts>'
            '<fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/>'
            '</fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
            '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
            '<cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
            '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs></styleSheet>',
        "xl/worksheets/sheet1.xml": sheet_xml,
    }
    temporary = str(path) + ".part"
    with zipfile.ZipFile(temporary, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    os.replace(temporary, path)


def hash_report_html(report: Dict[str, Any], limit: int = 20000) -> str:
    """A self-contained HTML report of one hashing run, in the style of the Autopsy report."""
    esc = html.escape
    comparison = report.get("standard_comparison")
    algorithms = report["algorithms"]
    labels = report["algorithm_labels"]
    mismatched = comparison["files_compared"] - comparison["identical_digests"] if comparison else 0
    if mismatched:
        word, colour = "FAIL", "#b3261e"
    elif report["error_count"]:
        word, colour = "PASS", "#2e7d4f"
    elif comparison:
        word, colour = "PASS", "#2e7d4f"
    else:
        word, colour = "COMPLETE", "#1f5f8b"
    rows = []
    for record in report["files"][:limit]:
        name = record.get("inner_path") or record.get("name", "")
        digests = "".join(
            "<div><span class='k'>%s</span><code>%s</code></div>" % (esc(labels.get(a, a)), esc(record.get(a, "")))
            for a in algorithms if record.get(a))
        status = "OK" if record["status"] == "ok" else "ERROR"
        if record["status"] == "ok" and record.get("matches_standard") is False:
            status = "MISMATCH"
        rows.append("<tbody><tr><td><b>%s</b><span class='w'>%s</span></td><td class='n'>%s</td>"
                    "<td class='n'>%s</td><td><span class='t %s'>%s</span></td></tr><tr class='d'>"
                    "<td colspan='4'>%s</td></tr></tbody>" % (
                        esc(name), esc(record.get("folder", "") or record.get("error", "")),
                        esc(format_size(record.get("size_bytes", 0))),
                        esc(fmt_duration_ms(record.get("elapsed_ms"))) if record["status"] == "ok" else "N/A",
                        "ok" if status == "OK" else "bad", status,
                        digests or "<span class='w'>%s</span>" % esc(record.get("error", ""))))
    extra = ("<p class='note'>The table lists the first %s of %s files; the saved hash list has every file.</p>"
             % (fmt_count(limit), fmt_count(len(report["files"])))) if len(report["files"]) > limit else ""
    speed = ""
    timing = algorithm_timing(report)
    if timing and not timing["drive_bound"] and timing["seconds"].get("blake3") \
            and timing["seconds"].get("blake3_standard"):
        ratio = timing["seconds"]["blake3_standard"] / timing["seconds"]["blake3"]
        speed = "<div class='f'><b>%s</b><span>%s than Standard BLAKE3</span></div>" % (
            fmt_x(ratio if ratio >= 1 else 1 / ratio), "faster" if ratio >= 1 else "slower")
    return """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Optimized BLAKE3 Hash Report</title>
<style>
body{margin:0;background:#eef1f0;color:#24333d;font-family:"Segoe UI",Arial,sans-serif;font-size:14px}
header{background:#15232d;color:#fff;padding:22px 36px}
header h1{margin:0;font-family:Bahnschrift,"Segoe UI",sans-serif;font-weight:600;font-size:24px}
header p{margin:4px 0 0;color:#b5c5cf;font-size:13px}
main{max-width:1180px;margin:0 auto;padding:24px 36px 40px}
.v{display:flex;background:#fff;border:1px solid #dde3e1;margin-bottom:18px}
.v .flag{width:7px;background:%(colour)s}.v .in{flex:1}
.say{display:flex;gap:16px;align-items:baseline;padding:16px 22px;flex-wrap:wrap}
.say b{font-family:Bahnschrift,"Segoe UI",sans-serif;font-size:30px;color:%(colour)s}
.figs{display:flex;flex-wrap:wrap;border-top:1px solid #ebefed}
.f{flex:1 1 180px;padding:12px 22px}.f+.f{border-left:1px solid #ebefed}
.f b{display:block;font-family:Bahnschrift,"Segoe UI",sans-serif;font-size:22px;color:#15232d}
.f span{color:#71808a;font-size:12px}
table{width:100%%;border-collapse:collapse;background:#fff;border:1px solid #dde3e1;font-size:13px}
th{text-align:left;background:#f6f8f7;color:#71808a;font-size:12px;padding:9px 18px;border-bottom:1px solid #dde3e1}
td{padding:9px 18px;vertical-align:top}.n{text-align:right;white-space:nowrap}
tbody{border-bottom:1px solid #ebefed}.d td{padding-top:0;padding-bottom:12px}
.w{display:block;color:#71808a;font-size:12px;margin-top:2px;overflow-wrap:anywhere}
.d div{display:flex;gap:12px;padding:2px 0}.k{width:110px;flex:0 0 auto;color:#71808a;font-size:12px}
code{font-family:"Cascadia Mono",Consolas,monospace;font-size:12px;overflow-wrap:anywhere}
.t{font-size:11px;font-weight:700;padding:2px 8px}.ok{background:#e5f2ea;color:#2e7d4f}.bad{background:#f9e8e6;color:#b3261e}
.note{color:#71808a;font-size:12px}
</style></head><body>
<header><h1>Optimized BLAKE3 Hash Report</h1><p>Generated %(when)s with the %(tool)s</p></header>
<main>
<div class="v"><div class="flag"></div><div class="in"><div class="say"><b>%(word)s</b><span>%(sentence)s</span></div>
<div class="figs"><div class="f"><b>%(files)s</b><span>files hashed, %(errors)s</span></div>
<div class="f"><b>%(data)s</b><span>of evidence data</span></div>
<div class="f"><b>%(time)s</b><span>at %(rate)s</span></div>%(speed)s</div></div></div>
%(extra)s
<table><thead><tr><th>File</th><th class="n">Size</th><th class="n">Time</th><th>Status</th></tr></thead>
%(rows)s</table>
<p class="note">Algorithms: %(algos)s. Hash values are hexadecimal.</p>
</main></body></html>""" % {
        "colour": colour, "word": word,
        "sentence": esc("%s files gave different Optimized and Standard BLAKE3 hashes." % mismatched if mismatched
                        else "Every file was hashed, and each Optimized BLAKE3 hash is identical to Standard BLAKE3."
                        if comparison and not report["error_count"]
                        else "%s could not be hashed." % plural(report["error_count"], "file")
                        if report["error_count"] else "Every file was hashed with Optimized BLAKE3."),
        "when": esc(datetime.now().strftime("%Y-%m-%d %H:%M:%S")), "tool": esc(TOOL_NAME),
        "files": fmt_count(report["ok_count"]), "errors": esc(plural(report["error_count"], "error")),
        "data": esc(format_size(report["total_bytes"])), "time": esc(fmt_duration_ms(report["blake3_seconds"] * 1000)),
        "rate": esc(fmt_rate(report["blake3_throughput_mib_s"])), "speed": speed, "extra": extra,
        "rows": "\n".join(rows), "algos": esc(", ".join(labels.get(a, a) for a in algorithms)),
    }


# ─────────────────────────────────────────────────────────────────────────────
# Correctness
# ─────────────────────────────────────────────────────────────────────────────

CHECKS = (
    ("V1", "Published test vectors", "All published vectors match"),
    ("V3", "Agreement with baseline BLAKE3", "Identical digest under every configuration"),
    ("H1", "Collision test", "No collisions"),
    ("H2", "Avalanche effect", "Close to 50 %"),
    ("H3", "Hash distribution", "χ² below 293.25 (p ≥ 0.05)"),
    ("H4", "Deterministic output", "100 % identical"),
)


def check_measured(code: str, p: Dict[str, Any]) -> str:
    if code == "V1":
        cases = p.get("cases") or []
        empty = next((c for c in cases if c.get("input_len") == 0), None)
        text = "%d of %d vectors matched" % (p["cases_total"] - p["cases_failed"], p["cases_total"])
        if empty is not None:
            text = ("Empty input matched, " if empty.get("passed") else "Empty input FAILED, ") + text
        return text
    if code == "V3":
        return "%s settings, %s" % (fmt_count(p["variants_tested"]), plural(len(p["mismatches"]), "mismatch",
                                                                             "mismatches"))
    if code == "H1":
        return "%s digests, %s" % (fmt_count(p["digests_compared"]), plural(p["collisions_found"], "collision"))
    if code == "H2":
        if not p.get("applicable", True):
            return "Not applicable"
        return "%.2f %% of output bits changed, %s inputs" % (p["mean_avalanche_percent"], fmt_count(p["inputs"]))
    if code == "H3":
        return "χ² = %.1f with %d df, p = %s" % (p["chi_square"], p["degrees_of_freedom"], fmt_p(p["p_value"]))
    if code == "H4":
        return "%.0f %% identical over %d repetitions" % (p["deterministic_percent"], p["repetitions_per_input"])
    return ""


def check_details(code: str, p: Dict[str, Any]) -> str:
    lines: List[str] = []
    if code == "V1":
        lines = ["Source: %s" % p.get("source", ""),
                 "Each of the %d inputs is checked in the hash, keyed hash and key derivation modes with a "
                 "%d-byte output." % (p["cases_total"], p["output_bytes_checked"]),
                 "Failed inputs: %d" % p["cases_failed"]]
    elif code == "V3":
        lines = ["Input: %s (%s)" % (p.get("input", "generated data"), format_size(p.get("input_bytes", 0))),
                 "Expected digest: %s" % p.get("expected_digest", ""),
                 "Every buffer size, thread count, reading method and configuration, including baseline "
                 "BLAKE3, produced this digest." if not p["mismatches"] else
                 "Mismatching settings: %s" % ", ".join(str(m.get("variant", m)) if isinstance(m, dict)
                                                         else str(m) for m in p["mismatches"][:10])]
    elif code == "H1":
        lines = ["Digests compared: %s (%s pairs)" % (fmt_count(p["digests_compared"]), fmt_count(p["pairs_compared"])),
                 "Collisions found: %d, collision rate %.3g" % (p["collisions_found"], p["collision_rate"])]
    elif code == "H2" and p.get("applicable", True):
        lines = ["Inputs: %s random inputs of %s bytes, one bit flipped in each" % (fmt_count(p["inputs"]),
                                                                                   fmt_count(p["input_bytes"])),
                 "Average change: %.2f %% (SD %.2f %%), %.1f of 256 bits on average, range %d to %d bits" % (
                     p["mean_avalanche_percent"], p["sd_avalanche_percent"], p["mean_changed_bits"],
                     p["min_changed_bits"], p["max_changed_bits"])]
    elif code == "H3":
        lines = ["Digests: %s (%s bytes counted, %s expected per byte value)" % (
            fmt_count(p["digests"]), fmt_count(p["bytes_counted"]), fmt_count(p["expected_per_byte_value"])),
                 "χ² = %.3f with %d degrees of freedom, p = %s" % (p["chi_square"], p["degrees_of_freedom"],
                                                                  fmt_p(p["p_value"]))]
    elif code == "H4":
        lines = ["Inputs: %s, each hashed %d times (%s repetitions in total)" % (
            fmt_count(p["inputs"]), p["repetitions_per_input"], fmt_count(p["repetitions"])),
                 "Identical repeated digests: %s" % fmt_count(p["identical_repeated_digests"])]
    if p.get("interpretation"):
        lines.append(p["interpretation"])
    return "\n".join(sanitize(line) for line in lines)


class CorrectnessPage(Page):
    title = "Correctness"
    subtitle = ("Confirms that the optimized engine produces standard BLAKE3 hashes and preserves the "
                "expected hash behavior.")

    def __init__(self, parent, app):
        super().__init__(parent, app)
        self._result: Optional[Dict[str, Any]] = None
        self._selected = "V1"

        run = Panel(self.body)
        row = frame(run)
        row.pack(fill="x", padx=S(20), pady=S(14))
        self._go = Btn(row, "Run all checks", self._start, kind="go", size="lg")
        self._go.pack(side="left")
        self._settings_btn = Btn(row, "Test settings", self._toggle_settings, kind="link")
        self._settings_btn.pack(side="right")
        WrapLabel(row, "Uses generated test data that covers every processing path. Takes about a minute.",
                  fg="muted", font="small").pack(side="left", fill="x", expand=True, padx=(S(18), S(12)))

        self._settings = frame(run, bg="well")
        hline(self._settings).pack(fill="x")
        grid = frame(self._settings, bg="well")
        grid.pack(fill="x", padx=S(20), pady=S(14))
        grid.columnconfigure(1, weight=1)
        self._samples = tk.IntVar(value=1000)
        self._variants = tk.IntVar(value=10000)
        self._input = tk.StringVar()
        label(grid, "Avalanche test inputs", fg="muted", bg="well").grid(row=0, column=0, sticky="w", pady=S(4))
        self._spin(grid, self._samples, 100, 20000, 100).grid(row=0, column=1, sticky="w", pady=S(4))
        label(grid, "Collision and distribution test digests", fg="muted", bg="well").grid(
            row=1, column=0, sticky="w", pady=S(4), padx=(0, S(16)))
        self._spin(grid, self._variants, 100, 100000, 500).grid(row=1, column=1, sticky="w", pady=S(4))
        label(grid, "Input for the baseline agreement check", fg="muted", bg="well").grid(
            row=2, column=0, sticky="w", pady=S(4))
        file_row = frame(grid, bg="well")
        file_row.grid(row=2, column=1, sticky="ew", pady=S(4))
        tk.Entry(file_row, textvariable=self._input, font=F["mono"], bg=P["field"], fg=P["text"], relief="flat",
                 highlightthickness=1, highlightbackground=P["field_line"], highlightcolor=P["seal"],
                 insertbackground=P["text"]).pack(side="left", fill="x", expand=True, ipady=S(4))
        Btn(file_row, "Browse", self._browse, bg="well").pack(side="left", padx=(S(8), 0))
        Btn(file_row, "Use generated data", lambda: self._input.set(""), kind="link", bg="well").pack(
            side="left", padx=(S(6), 0))
        WrapLabel(grid, "The defaults are 1,000 avalanche inputs and 10,000 digests. Leave the input empty to "
                        "use generated data larger than the multithreading threshold.",
                  fg="muted", bg="well", font="small").grid(row=3, column=0, columnspan=2, sticky="ew",
                                                            pady=(S(6), 0))

        meter_row = frame(run, bg="well")
        meter_row.pack(fill="x")
        hline(meter_row).pack(fill="x")
        self._meter = Meter(meter_row)
        self._meter.pack(fill="x", padx=S(20), pady=S(12))
        self._meter.set("Not run yet.", 0.0)
        self._meter_row = meter_row

        self._verdict = VerdictBand(self.body)

        results = Panel(self.body)
        self._results = results
        header = PanelHeader(results, "Check results", "Select a check to see its technical details.")
        Btn(header.tools, "Export results", self._export).pack(side="right")
        self._grid = frame(results)
        self._grid.pack(fill="x")
        self._rows: Dict[str, Dict[str, Any]] = {}
        self._narrow: Optional[bool] = None
        self._build_rows()
        self._grid.bind("<Configure>", lambda e: self._layout_rows(e.width), add="+")

        self._detail = frame(results, bg="well")
        self._detail.pack(fill="x")
        hline(self._detail).pack(fill="x")
        inner = frame(self._detail, bg="well")
        inner.pack(fill="x", padx=S(20), pady=(S(13), S(15)))
        self._detail_name = label(inner, "Published test vectors", fg="ink", bg="well", font="h2")
        self._detail_name.pack(anchor="w")
        self._detail_text = WrapLabel(inner, "Run the checks to see the details of each one.", fg="muted",
                                      bg="well", font="small")
        self._detail_text.pack(fill="x", pady=(S(3), 0))
        NoteRow(results, "These checks confirm a correct implementation and consistent hash behavior. They are "
                         "not a full cryptographic audit of BLAKE3.").pack(fill="x")
        self._saved = WrapLabel(self.body, "", fg="muted", bg="paper", font="small")

    def _spin(self, parent, var, low, high, step) -> tk.Spinbox:
        return tk.Spinbox(parent, from_=low, to=high, increment=step, textvariable=var, width=8, font=F["body"],
                          bg=P["field"], fg=P["text"], buttonbackground=P["well"], relief="flat",
                          highlightthickness=1, highlightbackground=P["field_line"], highlightcolor=P["seal"],
                          insertbackground=P["text"], justify="center")

    def _toggle_settings(self):
        if self._settings.winfo_manager():
            self._settings.pack_forget()
        else:
            self._settings.pack(fill="x", before=self._meter_row)

    def _browse(self):
        path = filedialog.askopenfilename(title="Select a file for the baseline agreement check")
        if path:
            self._input.set(path)

    def _build_rows(self):
        head = frame(self._grid, bg="well")
        self._head = head
        self._head_spacer = tk.Frame(head, bg=P["well"], width=S(22))
        self._head_labels = [label(head, text, fg="muted", bg="well", font="small_b")
                             for text in ("Check", "Measured", "Pass condition")]
        for code, name, condition in CHECKS:
            row = frame(self._grid)
            mark = Mark(row)
            title = label(row, name, fg="ink", font="body_b")
            measured = WrapLabel(row, "Not run", fg="soft", font="body")
            cond = WrapLabel(row, condition, fg="muted", font="small")
            line = hline(row, "rule2")
            for widget in (row, title, measured, cond):
                widget.bind("<Button-1>", lambda _e, c=code: self._select(c))
            mark.bind("<Button-1>", lambda _e, c=code: self._select(c))
            self._rows[code] = {"row": row, "mark": mark, "title": title, "measured": measured, "cond": cond,
                                "line": line}

    def _layout_rows(self, width: int):
        narrow = width < S(720)
        if narrow == self._narrow:
            return
        self._narrow = narrow
        self._head.pack_forget()
        for child in self._head.winfo_children():
            child.grid_forget()
        if not narrow:
            self._head.pack(fill="x")
            self._head.columnconfigure(1, weight=13, uniform="chk")
            self._head.columnconfigure(2, weight=14, uniform="chk")
            self._head.columnconfigure(3, weight=10, uniform="chk")
            self._head_spacer.grid(row=0, column=0, padx=(S(20), S(14)))
            for col, item in enumerate(self._head_labels, 1):
                item.grid(row=0, column=col, sticky="w", pady=S(8), padx=(0, S(14)))
        for code, *_rest in CHECKS:
            parts = self._rows[code]
            row = parts["row"]
            row.pack(fill="x")
            for widget in ("mark", "title", "measured", "cond", "line"):
                parts[widget].grid_forget()
            if narrow:
                row.columnconfigure(1, weight=1, uniform="")
                row.columnconfigure(2, weight=0, uniform="")
                row.columnconfigure(3, weight=0, uniform="")
                parts["mark"].grid(row=0, column=0, rowspan=3, sticky="n", padx=(S(20), S(12)), pady=S(12))
                parts["title"].grid(row=0, column=1, sticky="w", pady=(S(12), 0), padx=(0, S(20)))
                parts["measured"].grid(row=1, column=1, sticky="ew", padx=(0, S(20)))
                parts["cond"].grid(row=2, column=1, sticky="ew", pady=(0, S(12)), padx=(0, S(20)))
                parts["line"].grid(row=3, column=0, columnspan=2, sticky="ew")
            else:
                row.columnconfigure(1, weight=13, uniform="chk")
                row.columnconfigure(2, weight=14, uniform="chk")
                row.columnconfigure(3, weight=10, uniform="chk")
                parts["mark"].grid(row=0, column=0, padx=(S(20), S(14)), pady=S(11))
                parts["title"].grid(row=0, column=1, sticky="w", padx=(0, S(14)))
                parts["measured"].grid(row=0, column=2, sticky="ew", padx=(0, S(14)))
                parts["cond"].grid(row=0, column=3, sticky="ew", padx=(0, S(20)))
                parts["line"].grid(row=1, column=0, columnspan=4, sticky="ew")
        self._paint_selection()

    def _select(self, code: str):
        self._selected = code
        self._paint_selection()
        name = next(n for c, n, _x in CHECKS if c == code)
        self._detail_name.configure(text=name)
        procedure = self._procedure(code)
        self._detail_text.configure(text=check_details(code, procedure) if procedure else
                                    "Run the checks to see the details of each one.")

    def _paint_selection(self):
        for code, parts in self._rows.items():
            bg = P["select"] if code == self._selected and self._result else P["panel"]
            for key in ("row", "title", "measured", "cond"):
                parts[key].configure(bg=bg)
            parts["mark"].configure(bg=bg)

    def _procedure(self, code: str) -> Optional[Dict[str, Any]]:
        if not self._result:
            return None
        return next((p for p in self._result["procedures"] if p["procedure"].startswith(code)), None)

    def _start(self):
        if self.guard_busy():
            return
        path = self._input.get().strip() or None
        if path and not os.path.isfile(path):
            messagebox.showwarning("File not found", "The selected input is not a file.")
            return
        try:
            samples, variants = int(self._samples.get()), int(self._variants.get())
        except (ValueError, tk.TclError):
            messagebox.showerror("Invalid settings", "Use whole numbers for the test settings.")
            return
        self.busy = True
        self._go.set_enabled(False)

        def work(progress, cancel):
            result = run_validation(path, avalanche_inputs=samples, distribution_digests=variants,
                                    progress=progress, include_cross_check=False)
            RESULTS_DIR.mkdir(parents=True, exist_ok=True)
            out = RESULTS_DIR / ("correctness_%s.json" % timestamp())
            out.write_text(json.dumps(result, indent=2), encoding="utf-8")
            result["saved_to"] = str(out)
            return result

        BackgroundTask(self, work, on_progress=lambda m, f: self._meter.progress(friendly_progress(m), f),
                       on_done=self._done, on_error=self._error)
        self._meter.start("Starting")
        self.status("Running the correctness checks")

    def _done(self, result):
        self.busy = False
        self._go.set_enabled(True)
        self._result = result
        passed = 0
        for code, _name, _cond in CHECKS:
            procedure = self._procedure(code)
            parts = self._rows[code]
            if procedure is None:
                parts["mark"].set("na")
                parts["measured"].configure(text="Not run")
                continue
            if procedure.get("applicable", True) is False:
                parts["mark"].set("na")
            else:
                ok = bool(procedure.get("passed"))
                passed += ok
                parts["mark"].set("pass" if ok else "fail")
            parts["measured"].configure(text=check_measured(code, procedure),
                                        fg=P["soft"] if procedure.get("passed", True) else P["bad"])
        total = len(CHECKS)
        h1 = self._procedure("H1") or {}
        all_ok = passed == total
        self._verdict.set(
            "PASS" if all_ok else "FAIL", "ok" if all_ok else "bad",
            "All %d checks passed. The optimized engine produces standard BLAKE3 hashes under every setting."
            % total if all_ok else
            "%d of %d checks passed. Performance results are valid only when every check passes." % (passed, total),
            [("%d of %d" % (passed, total), "checks passed", "ok" if all_ok else "bad"),
             (fmt_count(h1.get("digests_compared", 0)), "digests compared", None),
             (fmt_duration_ms(result["duration_seconds"] * 1000), "total run time", None)])
        self._verdict.pack(fill="x", pady=(0, S(18)), before=self._results)
        self._select(self._selected)
        self._saved.configure(text="Saved to %s" % result["saved_to"])
        self._saved.pack(fill="x")
        self._meter.finish("Finished" if all_ok else "Finished with failures", "ok" if all_ok else "bad")
        self.status("Correctness checks complete")

    def _error(self, message, trace):
        self.busy = False
        self._go.set_enabled(True)
        self._meter.set("Failed: " + message, 0.0, tone="bad")
        self.report_error(message, trace)

    def _export(self):
        if not self._result:
            messagebox.showinfo("Nothing to export", "Run the checks first.")
            return
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        folder = filedialog.askdirectory(title="Choose where to save the check results", initialdir=str(RESULTS_DIR))
        if not folder:
            return
        stem = Path(folder) / ("correctness_%s" % timestamp())
        Path(str(stem) + ".json").write_text(json.dumps(self._result, indent=2), encoding="utf-8")
        with open(str(stem) + ".csv", "w", newline="", encoding="utf-8") as output:
            writer = csv.writer(output)
            writer.writerow(["check", "result", "measured", "pass_condition"])
            for code, name, condition in CHECKS:
                procedure = self._procedure(code)
                if procedure:
                    writer.writerow([name, "PASS" if procedure.get("passed") else
                                     ("N/A" if procedure.get("applicable", True) is False else "FAIL"),
                                     check_measured(code, procedure), condition])
        self._saved.configure(text="Exported to %s.json and %s.csv" % (stem, stem.name))
        self._saved.pack(fill="x")
        self.status("Check results exported")


# ─────────────────────────────────────────────────────────────────────────────
# Performance: results views (shared by the benchmark and the Autopsy import)
# ─────────────────────────────────────────────────────────────────────────────

def _time_unit(rows: Sequence[Dict[str, Any]]) -> Tuple[float, str]:
    means = [r["mean_ms"] for r in rows if r.get("mean_ms")]
    return (1000.0, "s") if means and max(means) >= 1000 else (1.0, "ms")


def measurement_values(row: Dict[str, Any]) -> List[str]:
    reduction = "–" if row["role"] in ("baseline", "reference") or row["reduction"] is None else fmt_pct(row["reduction"])
    return [row["name"], fmt_duration_ms(row["mean_ms"]), fmt_rate(row["throughput"]), fmt_pct(row["cpu"]),
            fmt_mib(row["memory"]), fmt_x(row["speedup"]), reduction, row["tag"]]


def statistics_values(row: Dict[str, Any], divisor: float, unit: str) -> List[str]:
    def t(value):
        return "%.2f" % (value / divisor) if value is not None else "N/A"
    mean_sd = "%s ± %s %s" % (t(row["mean_ms"]), t(row["sd_ms"]), unit)
    ci = row["ci95_ms"]
    ci_text = "%s – %s %s" % (t(ci[0]), t(ci[1]), unit) if ci else "N/A"
    if row["role"] in ("baseline", "reference") or row["test"] is None:
        normality = test = p = effect = "–"
    else:
        normality = ("normal, p = %s" if row["normal"] else "not normal, p = %s") % fmt_p(row["shapiro_p"])
        test = {"paired t-test": "Paired t-test"}.get(row["test"], row["test"])
        p = fmt_p(row["p_holm"])
        effect = "N/A" if row["d"] is None else "%.2f, %s" % (row["d"], row["magnitude"])
    return [row["name"], mean_sd, ci_text, fmt_pct(row["cv"]), normality, test, p, effect]


def write_model_tables(model: Dict[str, Any], folder: os.PathLike[str] | str, stem: str) -> List[str]:
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    divisor, unit = _time_unit(model["rows"])
    written = []

    def write(name: str, header: Sequence[str], rows: Sequence[Sequence[Any]]):
        path = folder / ("%s_%s.csv" % (stem, name))
        with open(path, "w", newline="", encoding="utf-8") as output:
            writer = csv.writer(output)
            writer.writerow(header)
            writer.writerows(rows)
        written.append(str(path))

    write("measurements", ["Configuration", "Execution time", "Throughput", "CPU", "Peak memory", "Speedup",
                           "Time reduction", "Result"], [measurement_values(r) for r in model["rows"]])
    write("statistics", ["Configuration", "Mean ± SD", "95 % CI", "CV", "Normality", "Test used", "p (Holm)",
                         "Effect size (d_z)"], [statistics_values(r, divisor, unit) for r in model["rows"]
                                                if r["role"] != "reference"])
    write("raw_values", ["code", "configuration", "trials", "mean_ms", "sd_ms", "ci95_low_ms", "ci95_high_ms",
                         "cv_percent", "throughput_mib_s", "cpu_percent", "peak_memory_mib", "speedup",
                         "percent_reduction", "shapiro_p", "test", "p_holm", "cohens_dz", "verdict"],
          [[r["code"], r["name"], r["n"], r["mean_ms"], r["sd_ms"], (r["ci95_ms"] or [None, None])[0],
            (r["ci95_ms"] or [None, None])[1], r["cv"], r["throughput"], r["cpu"], r["memory"], r["speedup"],
            r["reduction"], r["shapiro_p"], r["test"], r["p_holm"], r["d"], r["verdict"]] for r in model["rows"]])
    if model.get("amdahl"):
        write("parallel_efficiency", ["Configuration", "Observed speedup", "Parallel portion", "Upper limit",
                                      "Threads"],
              [[a["name"], fmt_x(a["speedup"]), fmt_pct(a["portion"] * 100), fmt_x(a["limit"]), a["threads"]]
               for a in model["amdahl"]])
    for kind, title in (("category", "File category"), ("size_tier", "Size range")):
        rows = (model.get("groups") or {}).get(kind) or []
        if rows:
            write("by_" + ("category" if kind == "category" else "size_range"),
                  [title, "Files", "Data", "Standard BLAKE3", "Optimized BLAKE3", "Speedup"],
                  [[r["group"], r["files"], format_size(r["bytes"] or 0), fmt_rate(r["standard"]),
                    fmt_rate(r["optimized"]), fmt_x(r["speedup"])] for r in rows])
    return written


class ResultsView(tk.Frame):
    VIEWS = (("summary", "Summary"), ("measure", "Measurements"), ("stats", "Statistics"),
             ("groups", "By category and size"))

    def __init__(self, parent, page: Page, stem: str):
        super().__init__(parent, bg=P["paper"])
        self._page, self._stem = page, stem
        self.model: Optional[Dict[str, Any]] = None
        bar = frame(self, bg="paper")
        bar.pack(fill="x", pady=(0, S(16)))
        self._switch = Segmented(bar, self.VIEWS, self._show, bg="paper", style="tabs")
        self._switch.pack(side="left")
        Btn(bar, "Export tables", self._export, kind="link", bg="paper").pack(side="right")
        self._warnings = frame(self, bg="warn_soft", highlightthickness=1, highlightbackground=P["rule"])
        self._warn_text = WrapLabel(self._warnings, "", fg="warn", bg="warn_soft", font="small")
        self._warn_text.pack(fill="x", padx=S(16), pady=S(10))
        self._views: Dict[str, tk.Frame] = {}

        summary = frame(self, bg="paper")
        self._verdict = VerdictBand(summary)
        self._verdict.pack(fill="x", pady=(0, S(18)))
        chart_panel = Panel(summary)
        PanelHeader(chart_panel, "Speedup over Standard BLAKE3",
                    "The dark line marks equal speed. Bars to its right are faster.")
        self._chart = SpeedChart(chart_panel)
        self._chart.pack(fill="x", pady=(S(4), S(8)))
        self._views["summary"] = summary

        measure = frame(self, bg="paper")
        panel = Panel(measure)
        self._measure_head = PanelHeader(panel, "Measurements by configuration", "")
        self._measure = DataTable(panel, [("name", "Configuration", 1.6, 150, "w"),
                                          ("time", "Execution time", 1.0, 105, "e"),
                                          ("thr", "Throughput", 1.0, 100, "e"), ("cpu", "CPU", 0.7, 70, "e"),
                                          ("mem", "Peak memory", 0.9, 95, "e"), ("speed", "Speedup", 0.7, 75, "e"),
                                          ("red", "Time reduction", 0.9, 105, "e"),
                                          ("result", "Result", 1.0, 110, "w")], height=7)
        self._measure.pack(fill="x")
        NoteRow(panel, "Speedup is the mean execution time of Standard BLAKE3 divided by the mean execution time "
                       "of the configuration. MD5 and SHA-256 are reference points and are not tested for "
                       "significance.").pack(fill="x")
        self._views["measure"] = measure

        stats = frame(self, bg="paper")
        panel = Panel(stats)
        PanelHeader(panel, "Statistical analysis of execution time",
                    "Trials paired by run order, significance level 0.05")
        self._stats = DataTable(panel, [("name", "Configuration", 1.4, 150, "w"),
                                        ("mean", "Mean ± SD", 1.2, 135, "e"), ("ci", "95 % CI", 1.2, 140, "e"),
                                        ("cv", "CV", 0.5, 60, "e"), ("norm", "Normality", 1.2, 140, "e"),
                                        ("test", "Test used", 1.2, 150, "w"), ("p", "p", 0.6, 70, "e"),
                                        ("effect", "Effect size", 0.9, 100, "e")], height=5,
                                hints={"ci": TERM_HINTS["ci"], "cv": TERM_HINTS["cv"],
                                       "norm": TERM_HINTS["normality"], "p": TERM_HINTS["p"],
                                       "effect": TERM_HINTS["effect"]})
        self._stats.pack(fill="x")
        NoteRow(panel, "Normality of the paired differences was tested with Shapiro–Wilk. A paired t-test was used "
                       "when the differences were normal, otherwise the Wilcoxon signed-rank test. p-values are "
                       "Holm-corrected across the comparisons with Standard BLAKE3.").pack(fill="x")
        self._amdahl_panel = Panel(stats)
        self._amdahl_head = PanelHeader(self._amdahl_panel, "Parallel efficiency", "")
        self._amdahl = DataTable(self._amdahl_panel, [("name", "Configuration", 1.4, 150, "w"),
                                                      ("speed", "Observed speedup", 1.0, 120, "e"),
                                                      ("portion", "Parallel portion", 1.0, 120, "e"),
                                                      ("limit", "Upper limit of speedup", 1.0, 150, "e")],
                                 height=2, hints={"portion": TERM_HINTS["portion"]})
        self._amdahl.pack(fill="x")
        self._views["stats"] = stats

        groups = frame(self, bg="paper")
        panel = Panel(groups)
        self._groups_head = PanelHeader(panel, "Throughput by file category", "")
        self._group_kind = Segmented(self._groups_head.tools, (("category", "Category"), ("size_tier", "Size range")),
                                     lambda _k: self._fill_groups())
        self._group_kind.pack(side="right")
        self._groups = DataTable(panel, [("group", "File category", 1.4, 150, "w"), ("files", "Files", 0.6, 70, "e"),
                                         ("data", "Data", 0.8, 90, "e"), ("std", "Standard BLAKE3", 1.0, 120, "e"),
                                         ("opt", "Optimized BLAKE3", 1.0, 125, "e"),
                                         ("speed", "Speedup", 0.6, 75, "e")], height=6)
        self._groups.pack(fill="x")
        self._groups_empty = WrapLabel(panel, "", fg="muted", font="body", anchor="center", justify="center")
        self._groups_note = NoteRow(panel, "")
        self._groups_note.pack(fill="x")
        self._views["groups"] = groups
        self._current = "summary"

    def set_model(self, model: Dict[str, Any]):
        self.model = model
        if model.get("warnings"):
            self._warn_text.configure(text="\n".join(model["warnings"]))
            self._warnings.pack(fill="x", pady=(0, S(16)), after=self._switch.master)
        else:
            self._warnings.pack_forget()
        self._verdict.set(model["word"], model["tone"], model["sentence"], model["figures"])
        lanes = []
        for row in model["rows"]:
            if row["role"] == "baseline":
                continue
            kind = "best" if row["role"] == "optimized" else ("ref" if row["role"] == "reference" else "tech")
            lanes.append((row["name"] + (", for reference" if row["role"] == "reference" else ""),
                          row["speedup"], kind))
        self._chart.set(lanes)
        self._measure_head.aside.configure(text=model["context"])
        self._measure_head.aside.pack(side="left", fill="x", expand=True, padx=(S(12), 0), pady=(S(3), 0))
        self._measure.clear()
        for row in model["rows"]:
            tags = ("ref",) if row["role"] == "reference" else (("strong",) if row["role"] in ("baseline", "optimized")
                                                               else ())
            self._measure.add(measurement_values(row), tags)
        divisor, unit = _time_unit(model["rows"])
        self._stats.clear()
        for row in model["rows"]:
            if row["role"] != "reference":
                self._stats.add(statistics_values(row, divisor, unit),
                                ("strong",) if row["role"] in ("baseline", "optimized") else ())
        self._amdahl.clear()
        if model.get("amdahl"):
            for item in model["amdahl"]:
                self._amdahl.add([item["name"], fmt_x(item["speedup"]), fmt_pct(item["portion"] * 100),
                                  fmt_x(item["limit"])], ("strong",) if item["code"] == "C4" else ())
            self._amdahl_head.aside.configure(
                text="Amdahl's Law with %s" % plural(model["cores"], "physical core") if model.get("cores")
                else "Amdahl's Law")
            self._amdahl_head.aside.pack(side="left", fill="x", expand=True, padx=(S(12), 0), pady=(S(3), 0))
            self._amdahl_panel.pack(fill="x", pady=(0, S(18)))
        else:
            self._amdahl_panel.pack_forget()
        self._fill_groups()
        self._show(self._current)

    def _fill_groups(self):
        if self.model is None:
            return
        kind = self._group_kind.value
        self._groups_head.title.configure(
            text="Throughput by file category" if kind == "category" else "Throughput by size range")
        self._groups.tree.heading("group", text="File category" if kind == "category" else "Size range")
        rows = (self.model.get("groups") or {}).get(kind) or []
        self._groups.clear()
        if rows:
            self._groups_empty.pack_forget()
            self._groups.pack(fill="x", before=self._groups_note)
            for row in rows:
                self._groups.add([row["group"], fmt_count(row["files"]), format_size(row["bytes"] or 0),
                                  fmt_rate(row["standard"]), fmt_rate(row["optimized"]), fmt_x(row["speedup"])])
            self._groups.set_height(min(10, len(rows)))
            note = self.model.get("groups_note", "")
            if kind == "size_tier":
                note += " Size ranges follow the buffer tiers."
        else:
            self._groups.pack_forget()
            note_text = self.model.get("groups_note", "")
            if self.model.get("source") != "autopsy":
                empty = "No per-file results were recorded."
            elif "Switch" in note_text:
                empty = note_text
            else:
                empty = ("Add the per-file lists from the case Reports folder, then select Analyze trials, to see "
                         "results by category and size range.")
            self._groups_empty.configure(text=empty)
            self._groups_empty.pack(fill="x", padx=S(20), pady=S(30), before=self._groups_note)
            note = "Standard and Optimized BLAKE3 must both be in the run to compare them by group."
        self._groups_note.text.configure(text=note)

    def _show(self, key: str):
        self._current = key
        for name, view in self._views.items():
            if name == key:
                view.pack(fill="x")
            else:
                view.pack_forget()

    def _export(self):
        if self.model is None:
            return
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        folder = filedialog.askdirectory(title="Choose where to save the tables", initialdir=str(RESULTS_DIR))
        if not folder:
            return
        written = write_model_tables(self.model, folder, "%s_%s" % (self._stem, timestamp()))
        self._page.status("Saved %s to %s" % (plural(len(written), "table"), folder))


# ─────────────────────────────────────────────────────────────────────────────
# Performance page
# ─────────────────────────────────────────────────────────────────────────────

class PerformancePage(Page):
    title = "Performance"
    subtitle = ("Execution time, throughput, CPU utilization and memory usage of each optimization technique, "
                "compared with Standard BLAKE3.")

    def __init__(self, parent, app):
        super().__init__(parent, app, tabs=(("bench", "Run benchmark"), ("import", "Import Autopsy trials")))
        self._bench = BenchmarkSection(self.body, self)
        self._import = ImportSection(self.body, self)
        self.on_tab("bench")

    def on_tab(self, key: str) -> None:
        if key == "bench":
            self._import.pack_forget()
            self._bench.pack(fill="x")
        else:
            self._bench.pack_forget()
            self._import.pack(fill="x")


class BenchmarkSection(tk.Frame):
    def __init__(self, parent, page: PerformancePage):
        super().__init__(parent, bg=P["paper"])
        self.page = page
        self._files: List[Any] = []
        self._images: List[Any] = []
        self._image_summaries: List[Dict[str, Any]] = []
        self._task: Optional[BackgroundTask] = None

        # evidence
        evidence = Panel(self)
        header = PanelHeader(evidence, "Evidence files", "Use a mixed set: small files test batching, large files "
                                                         "test threading.")
        tools = header.tools
        Btn(tools, "Create test files", self._create_test_files).pack(side="right")
        AddButton(tools, self._add_files, self._add_folder).pack(side="right", padx=(0, S(8)))
        intake = frame(evidence)
        intake.pack(fill="x", padx=S(20), pady=(S(14), S(12)))
        links = frame(intake)
        links.pack(side="right", anchor="n")
        Btn(links, "Clear list", self._clear, kind="link").pack(side="left")
        count = frame(intake)
        count.pack(side="left", fill="x", expand=True)
        line = frame(count)
        line.pack(anchor="w")
        self._count_big = label(line, "No files yet", fg="ink", font="num")
        self._count_big.pack(side="left")
        self._count_rest = label(line, "", fg="muted", font="num")
        self._count_rest.pack(side="left", padx=(S(6), 0))
        ready, detail = disk_image.available()
        self._count_detail = WrapLabel(count, "Add files, a folder or a disk image. A disk image adds the files "
                                              "inside it, read from every partition like an Autopsy data source."
                                       if ready else
                                       "Disk images: " + detail, fg="muted", font="small")
        self._count_detail.pack(fill="x", pady=(S(3), 0))
        self._check_box = frame(evidence, bg="well")
        hline(self._check_box).pack(fill="x")
        checks = frame(self._check_box, bg="well")
        checks.pack(fill="x", padx=S(20), pady=(S(10), S(10)))
        checks.columnconfigure(1, weight=1)
        self._checks = {}
        for row, key in enumerate(("amount", "small", "large", "memory")):
            mark = Mark(checks, bg="well")
            mark.grid(row=row, column=0, sticky="n", padx=(0, S(12)), pady=S(4))
            text = WrapLabel(checks, "", fg="soft", bg="well", font="body")
            text.grid(row=row, column=1, sticky="ew", pady=S(4))
            self._checks[key] = (mark, text)
        self._tiers = DataTable(evidence, [("range", "Size range", 1.2, 140, "w"), ("files", "Files", 0.6, 70, "e"),
                                           ("data", "Data", 0.7, 90, "e"),
                                           ("tech", "Technique that applies", 1.6, 180, "w")], height=6)
        self._tiers.pack(fill="x")
        self._files_table = DataTable(evidence, [("name", "File", 2.6, 220, "w"), ("size", "Size", 0.6, 90, "e"),
                                                 ("range", "Size range", 1.0, 130, "w"),
                                                 ("tech", "Technique", 0.8, 90, "w"), ("x", "", 0.0, 34, "center")],
                                      height=8, select="extended")
        self._files_table.tree.bind("<ButtonRelease-1>", self._row_click, add="+")
        self._files_table.tree.bind("<Delete>", lambda _e: self._remove())
        self._files_table.tree.bind("<BackSpace>", lambda _e: self._remove())
        self._files_menu = tk.Menu(self, tearoff=0)
        self._files_menu.add_command(label="Remove from list", command=self._remove)
        self._files_table.tree.bind("<Button-3>", self._files_popup)
        self._toggle = NoteRow(evidence, "")

        # configurations (left) and run (right), side by side above the evidence list
        self._top_row = frame(self, bg="paper")
        self._top_row.pack(fill="x", before=evidence)
        configs = Panel(self._top_row)
        configs.pack_forget()
        PanelHeader(configs, "Configurations", "Standard BLAKE3 always runs, because every result is compared "
                                               "with it.")
        self._config_grid = frame(configs)
        self._config_grid.pack(fill="x")
        self._config_vars: Dict[str, tk.BooleanVar] = {}
        self._config_rows: List[Dict[str, Any]] = []
        heads = frame(self._config_grid, bg="well")
        self._config_head = heads
        self._config_spacer = tk.Frame(heads, bg=P["well"], width=S(20))
        self._config_head_labels = [label(heads, t, fg="muted", bg="well", font="small_b") for t in
                                    ("Configuration", "Input buffer", "Small-file batching", "Threads")]
        for code in CONFIG_ORDER:
            var = tk.BooleanVar(value=True)
            self._config_vars[code] = var
            row = frame(self._config_grid)
            # The tick is drawn in the foreground colour. Left unset it is Windows' default black,
            # which cannot be seen on the dark theme's field colour.
            box = tk.Checkbutton(row, variable=var, bg=P["panel"], fg=P["ink"], activebackground=P["panel"],
                                 activeforeground=P["ink"], disabledforeground=P["muted"],
                                 selectcolor=P["field"], highlightthickness=0, bd=0, cursor="hand2",
                                 command=self._refresh_plan)
            if code == "C0":
                box.configure(state="disabled")
            ref = code.startswith("R")
            name = label(row, CONFIG_NAMES[code] + (", for reference" if ref else ""),
                         fg="faint" if ref else "ink", font="body" if ref else "body_b")
            if code != "C0":
                name.configure(cursor="hand2")
                name.bind("<Button-1>", lambda _e, v=var: (v.set(not v.get()), self._refresh_plan()))
            traits = [WrapLabel(row, t, fg="faint" if ref else "soft", font="small") for t in CONFIG_TRAITS[code]]
            summary = WrapLabel(row, "; ".join("%s: %s" % (k, v) for k, v in zip(
                ("Buffer", "Batching", "Threads"), CONFIG_TRAITS[code])), fg="muted", font="small")
            self._config_rows.append({"row": row, "box": box, "name": name, "traits": traits, "summary": summary,
                                      "line": hline(row, "rule2")})
        self._config_narrow: Optional[bool] = None
        self._config_grid.bind("<Configure>", lambda e: self._layout_configs(e.width), add="+")
        NoteRow(configs, "Every configuration hashes the same files through the same engine. Only buffer sizing, "
                         "batching and threading change. The CPU instruction set (%s) is the same in all of them."
                % detected_simd_tier().split(" (")[0].split(" capable")[0]).pack(fill="x")

        # run: placed at the top, so Run benchmark is in view as soon as files are added
        run = Panel(self._top_row)
        run.pack_forget()
        self._configs_panel, self._run_panel = configs, run
        self._top_narrow: Optional[bool] = None
        self._top_row.bind("<Configure>", lambda e: self._layout_top(e.width), add="+")
        self._layout_top(1400)
        PanelHeader(run, "Run", "How many trials to run, then start.")
        trials_row = Flow(run, gap=12)
        trials_row.pack(fill="x", padx=S(20), pady=(S(14), S(12)))
        trials_row.add(label(trials_row, "Trials", fg="muted", font="body"))
        self._trials = tk.IntVar(value=FULL_TRIALS)
        self._trials.trace_add("write", lambda *_a: self._refresh_plan())
        self._trial_mode = Segmented(trials_row, (("quick", "Quick check, %d" % QUICK_TRIALS),
                                                  ("full", "Full evaluation, %d" % FULL_TRIALS),
                                                  ("custom", "Custom")), self._set_trials, value="full")
        trials_row.add(self._trial_mode)
        self._custom = tk.Spinbox(trials_row, from_=3, to=200, textvariable=self._trials, width=5, font=F["body"],
                                  bg=P["field"], fg=P["text"], buttonbackground=P["well"], relief="flat",
                                  highlightthickness=1, highlightbackground=P["field_line"],
                                  highlightcolor=P["seal"], justify="center", insertbackground=P["text"])
        trials_row.add(self._custom)
        trials_row.set_visible(self._custom, False)
        self._trials_row = trials_row
        self._steady = tk.BooleanVar(value=os.name == "nt")
        self._steady_clock = SteadyClock(page.app.settings)
        if os.name == "nt":
            steady_row = Flow(run, gap=10)
            steady_row.pack(fill="x", padx=S(20), pady=(0, S(10)))
            steady_box = tk.Checkbutton(steady_row, text="Keep the CPU speed steady (turbo boost off during the run)",
                                        variable=self._steady, bg=P["panel"], fg=P["soft"],
                                        activebackground=P["panel"], activeforeground=P["ink"],
                                        selectcolor=P["field"], font=F["body"], highlightthickness=0, bd=0,
                                        cursor="hand2")
            steady_row.add(steady_box)
            Tooltip(steady_box, lambda _e: "Sets the power plan's maximum processor state to 99 % for the run and "
                                           "puts the old value back afterwards. Times are a little slower, but "
                                           "they no longer drop as the laptop heats up, so trials agree.")
        self._plan = WrapLabel(run, "Each trial runs every configuration in a rotated order, after untimed "
                                    "warm-ups.", fg="muted", font="small")
        self._plan.pack(fill="x", padx=S(20), pady=(0, S(12)))
        launch = frame(run, bg="well")
        launch.pack(side="bottom", fill="x")      # stays at the bottom of the panel, level with Configurations
        hline(launch).pack(fill="x")
        row = frame(launch, bg="well")
        row.pack(fill="x", padx=S(20), pady=S(13))
        self._go = Btn(row, "Run benchmark", self._start, kind="go", size="lg", bg="well")
        self._go.pack(side="left")
        self._cancel = Btn(row, "Cancel", self._cancel_task, bg="well")
        self._meter = Meter(row)
        self._meter.pack(side="left", fill="x", expand=True, padx=(S(18), 0))
        self._meter.set("Add evidence files below, then select Run benchmark.", 0.0)

        self._empty = Panel(self)
        WrapLabel(self._empty, "When the run finishes, results appear here in four views: Summary, Measurements, "
                               "Statistics, and By category and size. They are also saved to the results folder.",
                  fg="muted", font="body", anchor="center", justify="center").pack(fill="x", padx=S(20), pady=S(30))
        self._results = ResultsView(self, page, "benchmark")
        self._saved = WrapLabel(self, "", fg="muted", bg="paper", font="small")
        self._refresh()

    def _layout_top(self, width: int):
        """Run on the left and Configurations on the right when there is room; otherwise Run on top."""
        narrow = width < S(1100)
        if narrow == self._top_narrow:
            return
        self._top_narrow = narrow
        for panel in (self._configs_panel, self._run_panel):
            panel.grid_forget()
        if narrow:
            self._top_row.columnconfigure(0, weight=1, uniform="")
            self._top_row.columnconfigure(1, weight=0, uniform="")
            self._run_panel.grid(row=0, column=0, sticky="nsew", pady=(0, S(18)))
            self._configs_panel.grid(row=1, column=0, sticky="nsew", pady=(0, S(18)))
        else:
            self._top_row.columnconfigure(0, weight=11, uniform="top")     # Run, the wider side
            self._top_row.columnconfigure(1, weight=9, uniform="top")      # Configurations
            self._run_panel.grid(row=0, column=0, sticky="nsew", padx=(0, S(9)), pady=(0, S(18)))
            self._configs_panel.grid(row=0, column=1, sticky="nsew", padx=(S(9), 0), pady=(0, S(18)))

    # configurations layout
    def _layout_configs(self, width: int):
        narrow = width < S(760)
        if narrow == self._config_narrow:
            return
        self._config_narrow = narrow
        self._config_head.pack_forget()
        for item in self._config_head_labels + [self._config_spacer]:
            item.grid_forget()
        weights = (12, 13, 17, 14)
        if not narrow:
            self._config_head.pack(fill="x")
            self._config_spacer.grid(row=0, column=0, padx=(S(16), S(6)))
            for col, (item, weight) in enumerate(zip(self._config_head_labels, weights), 1):
                self._config_head.columnconfigure(col, weight=weight, uniform="cfg")
                item.grid(row=0, column=col, sticky="w", pady=S(5), padx=(0, S(10)))
        for parts in self._config_rows:
            parts["row"].pack(fill="x")
            for widget in [parts["box"], parts["name"], parts["summary"], parts["line"]] + parts["traits"]:
                widget.grid_forget()
            row = parts["row"]
            if narrow:
                for col in range(1, 5):
                    row.columnconfigure(col, weight=1 if col == 1 else 0, uniform="")
                parts["box"].grid(row=0, column=0, rowspan=2, sticky="n", padx=(S(16), S(6)), pady=S(5))
                parts["name"].grid(row=0, column=1, sticky="w", pady=(S(5), 0), padx=(0, S(16)))
                parts["summary"].grid(row=1, column=1, sticky="ew", pady=(0, S(5)), padx=(0, S(16)))
                parts["line"].grid(row=2, column=0, columnspan=2, sticky="ew")
            else:
                for col, weight in enumerate(weights, 1):
                    row.columnconfigure(col, weight=weight, uniform="cfg")
                parts["box"].grid(row=0, column=0, padx=(S(16), S(6)), pady=S(3))
                parts["name"].grid(row=0, column=1, sticky="w", padx=(0, S(12)))
                for col, trait in enumerate(parts["traits"], 2):
                    trait.grid(row=0, column=col, sticky="ew", padx=(0, S(12)))
                parts["line"].grid(row=1, column=0, columnspan=5, sticky="ew")

    # files
    @staticmethod
    def _key(item) -> str:
        return item if isinstance(item, str) else item.path

    @staticmethod
    def _size(item) -> int:
        return os.path.getsize(item) if isinstance(item, str) else item.size

    @staticmethod
    def _display(item) -> str:
        if isinstance(item, str):
            return os.path.basename(item)
        return "%s › %s%s" % (os.path.basename(item.image.path), item.inner_path,
                              "  (deleted)" if item.kind == "deleted file" else "")

    def _refresh(self):
        sizes = [self._size(item) for item in self._files]
        if self._files:
            self._toggle.pack(fill="x")          # the note at the bottom of the panel; the rest packs above it
        if sizes:
            small = sum(1 for s in sizes if s < SMALL_FILE_LIMIT)
            self._count_big.configure(text=plural(len(sizes), "file"))
            self._count_rest.configure(text="selected, %s" % format_size(sum(sizes)))
            inside = sum(1 for item in self._files if not isinstance(item, str))
            self._count_detail.configure(text="%s under %s and %s of %s or larger%s." % (
                fmt_count(small), LIMIT_TEXT, fmt_count(len(sizes) - small), LIMIT_TEXT,
                ", %s from disk images" % fmt_count(inside) if inside else ""))
        else:
            self._count_big.configure(text="No files yet")
            self._count_rest.configure(text="")
        self._update_checks(sizes)
        self._tiers.clear()
        counts: Dict[int, List[int]] = {}
        for size in sizes:
            index = next(i for i, tier in enumerate(SIZE_TIERS) if tier[0] == size_tier(size))
            counts.setdefault(index, []).append(size)
        for index in sorted(counts):
            self._tiers.add([SIZE_RANGE_NAMES[index], fmt_count(len(counts[index])), format_size(sum(counts[index])),
                             TIER_TECHNIQUE[index]])
        self._tiers.set_height(max(1, len(counts)))
        if counts:
            self._tiers.pack(fill="x", before=self._toggle)
        else:
            self._tiers.pack_forget()
        self._files_table.clear()
        for item in self._files[:FILE_LIST_LIMIT]:
            size = self._size(item)
            self._files_table.add([self._display(item), format_size(size), SIZE_RANGE_BY_TIER[size_tier(size)],
                                   "Threading" if size >= SMALL_FILE_LIMIT else "Batching", "✕"],
                                  iid=self._key(item))
        if self._files:
            self._files_table.set_height(min(10, len(self._files)))
            self._files_table.pack(fill="x", before=self._toggle)
            self._toggle.text.configure(text=("Click ✕ to remove a file. " if len(self._files) <= FILE_LIST_LIMIT else
                                              "The list shows the first %s of %s files; all of them are measured. "
                                              % (fmt_count(FILE_LIST_LIMIT), fmt_count(len(self._files))))
                                        + "Files are listed from smallest to largest.")
        else:
            self._files_table.pack_forget()
            self._toggle.pack_forget()
        self._refresh_plan()
        if not self.page.busy:
            self._meter.set("%s ready. Select Run benchmark to start." % plural(len(sizes), "file") if sizes else
                            "Add evidence files below, then select Run benchmark.", 0.0)

    def workload_problems(self, sizes: Sequence[int]) -> List[str]:
        problems = power_problems()
        small = sum(1 for s in sizes if s < SMALL_FILE_LIMIT)
        if small < 2:
            problems.append("Batching cannot be measured: it needs at least two files under %s." % LIMIT_TEXT)
        if not any(s >= SMALL_FILE_LIMIT for s in sizes):
            problems.append("Threading cannot be measured: it needs at least one file of %s or larger." % LIMIT_TEXT)
        if sum(sizes) < MIN_BENCHMARK_BYTES:
            problems.append("The files total only %s, so each trial lasts a few milliseconds and small delays in "
                            "Windows decide the times. Use at least %s." % (
                                format_size(sum(sizes)), format_size(MIN_BENCHMARK_BYTES)))
        free = available_memory_bytes()
        if free and sum(sizes) > free // 2:
            problems.append("The files (%s) are larger than half the free memory (%s free), so every trial reads "
                            "them from the drive and the drive's speed decides the times."
                            % (format_size(sum(sizes)), format_size(free)))
        return problems

    def _update_checks(self, sizes: Sequence[int]):
        if not sizes:
            self._check_box.pack_forget()
            return
        small = sum(1 for s in sizes if s < SMALL_FILE_LIMIT)
        large = sum(1 for s in sizes if s >= SMALL_FILE_LIMIT)
        free = available_memory_bytes()
        fits = not free or sum(sizes) <= free // 2
        enough = sum(sizes) >= MIN_BENCHMARK_BYTES
        states = {
            "amount": ("pass" if enough else "fail",
                       "%s in total: each trial is long enough to time reliably." % format_size(sum(sizes))
                       if enough else
                       "Only %s in total: each trial would last a few milliseconds, so small delays in Windows "
                       "would decide the times. Use at least %s, or click Create test files."
                       % (format_size(sum(sizes)), format_size(MIN_BENCHMARK_BYTES))),
            "small": ("pass" if small >= 2 else "fail",
                      "%s under %s: batching can be measured." % (plural(small, "file"), LIMIT_TEXT) if small >= 2 else
                      "Batching needs at least two files under %s. Add a folder of documents or images, or the "
                      "files inside a disk image." % LIMIT_TEXT),
            "large": ("pass" if large else "fail",
                      "%s of %s or larger: threading can be measured." % (plural(large, "file"), LIMIT_TEXT) if large
                      else "Threading needs at least one file of %s or larger, such as a video or an archive."
                      % LIMIT_TEXT),
            "memory": ("pass" if fits else "fail",
                       ("Fits in memory (%s of %s free): trials are not slowed by the drive."
                        % (format_size(sum(sizes)), format_size(free))) if fits and free else
                       "Fits in memory." if fits else
                       "Too large for the free memory (%s, %s free): every trial would re-read the drive, so the "
                       "drive's speed would decide the times. Use a smaller set of files." % (
                           format_size(sum(sizes)), format_size(free))),
        }
        for key, (state, text) in states.items():
            mark, label_widget = self._checks[key]
            mark.set(state)
            label_widget.configure(text=text, fg=P["soft"] if state == "pass" else P["bad"])
        self._check_box.pack(fill="x", before=self._tiers if self._tiers.winfo_manager() else self._toggle)

    def _refresh_plan(self):
        if not hasattr(self, "_plan"):
            return
        sizes = [self._size(item) for item in self._files]
        warmups = warmups_for(sizes, self._config_count())
        planned = planned_read_bytes(sizes, self._trials_value(), warmups, self._config_count()) if sizes else 0
        self._plan.configure(text="Each trial runs every configuration in a rotated order, after %s, in a "
                                  "separate process so the window cannot slow the timing. Short passes are repeated "
                                  "until a trial lasts at least half a second, and trials interrupted by another "
                                  "program are replaced." % (
                                      "one untimed warm-up" if warmups == 1 else "%d untimed warm-ups" % warmups)
                             + (" This run reads about %s in total." % format_size(planned) if planned else ""))

    def _config_count(self) -> int:
        return sum(1 for code, var in self._config_vars.items() if var.get() or code == "C0")

    def _trials_value(self) -> int:
        try:
            return max(1, int(self._trials.get()))
        except (ValueError, tk.TclError):
            return FULL_TRIALS

    def _set_trials(self, mode: str):
        self._trials_row.set_visible(self._custom, mode == "custom")
        if mode != "custom":
            self._trials.set(QUICK_TRIALS if mode == "quick" else FULL_TRIALS)
        self._refresh()

    def _files_popup(self, event):
        tree = self._files_table.tree
        row = tree.identify_row(event.y)
        if row:
            if row not in tree.selection():
                tree.selection_set(row)
            self._files_menu.tk_popup(event.x_root, event.y_root)

    def _row_click(self, event):
        """A click on the ✕ of a row removes that file."""
        tree = self._files_table.tree
        if tree.identify_region(event.x, event.y) != "cell":
            return
        try:
            key = self._files_table._visible()[int(tree.identify_column(event.x).replace("#", "")) - 1]
        except (ValueError, IndexError):
            return
        row = tree.identify_row(event.y)
        if key == "x" and row:
            self._remove({row})

    def _add(self, paths):
        known = {self._key(item) for item in self._files}
        for path in paths:
            if not isinstance(path, str):
                if path.path not in known:
                    self._files.append(path)
                    known.add(path.path)
                continue
            path = str(Path(path).resolve())
            if os.path.isfile(path) and path not in known:
                self._files.append(path)
                known.add(path)
        self._files.sort(key=self._size)
        self._refresh()

    def _add_files(self):
        if not self.page.busy:
            self._add_checked(filedialog.askopenfilenames(title="Select evidence files"))

    def _add_folder(self):
        if self.page.busy:
            return
        folder = filedialog.askdirectory(title="Select a folder (subfolders are included)")
        if folder:
            self._add_checked([str(p) for p in Path(folder).rglob("*") if p.is_file()])

    def _add_checked(self, paths):
        """Add files. A disk image adds the files inside it, as an Autopsy data source does."""
        paths = list(paths)
        ready, _detail = disk_image.available()
        images = [p for p in paths if disk_image.is_disk_image(p) and not disk_image.is_later_segment(p)] \
            if ready else []
        segments = [p for p in paths if ready and disk_image.is_later_segment(p)]
        self._add([p for p in paths if p not in images and p not in segments])
        if images:
            self._open_images(images)

    def _add_image(self):
        if self.page.guard_busy():
            return
        ready, detail = disk_image.available()
        if not ready:
            messagebox.showwarning("Disk images unavailable", detail)
            return
        chosen = filedialog.askopenfilenames(title="Select disk images", filetypes=[
            ("Disk images", " ".join("*" + e for e in disk_image.IMAGE_EXTENSIONS) + " *.E01"), ("All files", "*.*")])
        self._open_images(chosen)

    def _create_test_files(self):
        """Write a reproducible mixed set of files that meets every workload check, then add it."""
        if self.page.busy:
            return
        free = available_memory_bytes()
        budget = TEST_SET_BYTES if not free else max(MIN_BENCHMARK_BYTES * 2, min(TEST_SET_BYTES, free // 4))
        large = [size for size in TEST_LARGE_SIZES]
        while sum(large) + TEST_SMALL_BYTES > budget and len(large) > 1:
            large.pop()
        folder = RESULTS_DIR / "test_files"
        if not messagebox.askyesno(
                "Create test files",
                "This writes %s small files and %s large files (about %s) to:\n%s\n\n"
                "The small files test batching and the large files test threading, and the set fits in the free "
                "memory. BLAKE3 takes the same time for any content of the same size, so generated content gives "
                "the same timings as real files.\n\nCreate them?" % (
                    TEST_SMALL_COUNT, len(large), format_size(sum(large) + TEST_SMALL_BYTES), folder)):
            return
        self.page.busy = True

        def work(progress, cancel):
            from dataset_tool import generate_size_sweep, generate_small_file_corpus
            small = generate_small_file_corpus(
                folder / "small", count=TEST_SMALL_COUNT, min_size=1024, max_size=4 * MIB,
                progress=lambda m, f: progress(m, 0.3 * f))
            if cancel.is_set():
                raise OperationCancelled("cancelled")
            big = generate_size_sweep(folder / "large", sizes=large,
                                      progress=lambda m, f: progress(m, 0.3 + 0.7 * f))
            return [str(p) for p in small + big]

        def done(paths):
            self.page.busy = False
            self._add(paths)
            self._meter.set("Created and added %s." % plural(len(paths), "test file"), 1.0, tone="ok")

        def error(message, trace):
            self.page.busy = False
            self._meter.set("Could not create the test files: " + message, 0.0, tone="bad")
            self.page.report_error(message, trace)

        BackgroundTask(self, work, on_progress=self._meter.progress, on_done=done, on_error=error)
        self._meter.start("Creating test files")

    def _open_images(self, chosen):
        already = {summary["image"] for summary in self._image_summaries}
        chosen = [path for path in chosen if str(Path(path).resolve()) not in already]
        if not chosen:
            return
        self.page.busy = True

        def work(progress, cancel):
            opened = []
            try:
                for number, path in enumerate(chosen):
                    progress("Reading the file systems of %s" % os.path.basename(path), number / len(chosen))
                    opened.append(disk_image.list_contents(path))
            except Exception:
                for image, _entries, _skipped in opened:
                    image.close()
                raise
            return opened

        def done(opened):
            self.page.busy = False
            for image, entries, skipped in opened:
                self._images.append(image)
                summary = image.summary()
                summary.update(files=len(entries), skipped=skipped, files_bytes=sum(e.size for e in entries))
                self._image_summaries.append(summary)
                self._add(entries)
            self._meter.set("Added the files inside %s." % plural(len(opened), "disk image"), 1.0, tone="ok")

        def error(message, trace):
            self.page.busy = False
            self._meter.set("Could not read the disk image: " + message, 0.0, tone="bad")
            self.page.report_error(message, trace)

        BackgroundTask(self, work, on_progress=self._meter.progress, on_done=done, on_error=error)
        self._meter.start("Reading the disk image")

    def _remove(self, rows: Optional[set] = None):
        if self.page.busy:
            return
        selected = set(rows) if rows else set(self._files_table.tree.selection())
        if not selected:
            self.page.status("Click ✕ on a row to remove that file")
            return
        if not confirm_remove(sorted(selected)):
            return
        self._files = [item for item in self._files if self._key(item) not in selected]
        self.page.status("%s removed from the list" % plural(len(selected), "file"))
        self._refresh()

    def _clear(self):
        if self.page.busy:
            return
        if self._files and not messagebox.askyesno(
                "Clear the list?", "Remove all %s from the benchmark list?" % plural(len(self._files), "file"),
                icon="warning"):
            return
        self._files.clear()
        for image in self._images:
            image.close()
        self._images.clear()
        self._image_summaries.clear()
        self._refresh()

    # run
    def _start(self):
        if self.page.guard_busy():
            return
        if not self._files:
            messagebox.showwarning("No files", "Add evidence files first.")
            return
        trials = self._trials_value()
        codes = [code for code, var in self._config_vars.items() if var.get() or code == "C0"]
        files = list(self._files)
        summaries = []
        for summary in self._image_summaries:
            used = [f for f in files if not isinstance(f, str) and f.image.path == summary["image"]]
            if used:
                summaries.append(dict(summary, files=len(used), files_bytes=sum(f.size for f in used)))
        problems = self.workload_problems([self._size(f) for f in files])
        if problems and not messagebox.askyesno(
                "These files cannot show every technique",
                "\n\n".join(problems) + "\n\nRun the benchmark anyway?"):
            return
        sizes = [self._size(f) for f in files]
        warmups = warmups_for(sizes, len(codes))
        planned = planned_read_bytes(sizes, trials, warmups, len(codes))
        if planned > 200 * 1024 ** 3 and not messagebox.askyesno(
                "Large benchmark", "This run reads about %s in total. At 2 GB/s that takes about %.1f hours. "
                "Continue?" % (format_size(planned), planned / (2 * 1024 ** 3) / 3600)):
            return
        self.page.busy = True
        self._go.set_enabled(False)
        # Results of an earlier run are hidden while this one measures, so they are not mistaken for it.
        self._results.pack_forget()
        self._saved.pack_forget()
        self._empty.pack(fill="x")
        self.page.app.pause_worker_pool()
        self._steady_state = self._steady_clock.engage() if self._steady.get() else "off"
        stem = "benchmark_" + timestamp()
        handlers = dict(on_progress=lambda m, f: self._meter.progress(clean_progress(m), f),
                        on_done=self._done, on_error=self._error, on_cancel=self._cancelled)
        if all(isinstance(f, str) for f in files):
            self._task = ProcessTask(self, benchmark_process_main,
                                     (files, codes, trials, warmups, stem, str(RESULTS_DIR), summaries), **handlers)
        else:
            # Files inside an open disk image cannot be handed to another process; measure here instead.
            def work(progress, cancel):
                keep_system_awake(True)
                try:
                    report = run_configuration_trials(files, configurations=codes, trials=trials, warmups=warmups,
                                                      progress=progress, cancel=cancel)
                finally:
                    keep_system_awake(False)
                report["disk_images"] = summaries
                report["timing_environment"] = {"separate_process": False, "warmups": warmups}
                report["exports"] = export_report(report, RESULTS_DIR, stem)
                return report

            self._task = BackgroundTask(self, work, **handlers)
        self._cancel.pack(side="right", padx=(S(14), 0))
        self._meter.start("Computing the reference hashes")
        self.page.status("Benchmark running")

    def _cancel_task(self):
        if self._task is not None:
            self._task.cancel.set()
            self._cancel.set_enabled(False)
            self._meter.set("Cancelling after the current step", None)

    def _end(self):
        self.page.busy = False
        self._task = None
        self._steady_clock.release()
        self.page.app.resume_worker_pool()
        self._go.set_enabled(True)
        self._cancel.set_enabled(True)
        self._cancel.pack_forget()

    def _done(self, report):
        self._end()
        self._empty.pack_forget()
        steady = getattr(self, "_steady_state", "off")
        report.setdefault("timing_environment", {})["turbo_boost"] = {
            "on": "off for the run", "already": "off in the power plan"}.get(steady, "on")
        model = model_from_benchmark(report)
        if steady == "failed":
            model["warnings"].append("Turbo boost could not be turned off (powercfg was refused), so the CPU speed "
                                     "could change during the run.")
        self._results.set_model(model)
        self._results.pack(fill="x")
        self.after(150, lambda: self.page.scroll_to(self._results))
        exports = report["exports"]
        self._saved.configure(text="Saved to %s: %s" % (RESULTS_DIR, ", ".join(os.path.basename(p)
                                                                               for p in exports.values())))
        self._saved.pack(fill="x", pady=(0, S(10)))
        self._meter.finish("Finished. Every configuration reproduced every file's hash.", "ok")
        self.page.status("Benchmark complete")

    def _restore_previous(self):
        if self._results.model is not None:
            self._empty.pack_forget()
            self._results.pack(fill="x")

    def _cancelled(self):
        self._end()
        self._restore_previous()
        self._meter.set("Cancelled. No partial results were saved.", 0.0, tone="warn")
        self.page.status("Benchmark cancelled")

    def _error(self, message, trace):
        self._end()
        self._restore_previous()
        self._meter.set("Failed: " + sanitize(message), 0.0, tone="bad")
        self.page.report_error(sanitize(message), trace)


class ImportSection(tk.Frame):
    def __init__(self, parent, page: PerformancePage):
        super().__init__(parent, bg=P["paper"])
        self.page = page
        self._analysis: Optional[Dict[str, Any]] = None
        self._rows: List[Dict[str, Any]] = []
        self._groups: Optional[Dict[str, Any]] = None
        WrapLabel(self, "Load the trial results that the Autopsy module records after each ingest run, and analyze "
                        "them with the same views.", fg="muted", bg="paper", font="body").pack(fill="x", pady=(0, S(14)))
        form_panel = Panel(self)
        form = frame(form_panel)
        form.pack(fill="x", padx=S(20), pady=(S(16), S(14)))
        form.columnconfigure(1, weight=1)
        default_csv = TRIALS_DEFAULT_DIR / "autopsy_trials.csv"
        self._csv = tk.StringVar(value=str(default_csv) if default_csv.is_file() else "")
        self._lists = tk.StringVar()
        for row, (text, var, command) in enumerate((("Trial results", self._csv, self._browse_csv),
                                                    ("Per-file lists", self._lists, self._browse_lists))):
            label(form, text, fg="muted").grid(row=row, column=0, sticky="w", padx=(0, S(14)), pady=S(5))
            tk.Entry(form, textvariable=var, font=F["mono"], bg=P["field"], fg=P["text"], relief="flat",
                     highlightthickness=1, highlightbackground=P["field_line"], highlightcolor=P["seal"],
                     insertbackground=P["text"]).grid(row=row, column=1, sticky="ew", ipady=S(5), pady=S(5))
            Btn(form, "Browse", command).grid(row=row, column=2, sticky="e", padx=(S(8), 0), pady=S(5))
        action = Flow(form, gap=14)
        action.grid(row=2, column=1, columnspan=2, sticky="ew", pady=(S(8), 0))
        self._go = action.add(Btn(action, "Analyze trials", self._analyze, kind="go"))
        action.add(WrapLabel(action, "The trial results file is saved in BLAKE3_Trials in your user folder. The "
                                     "per-file lists (optional) are the _files.csv reports in each case's Reports "
                                     "folder.", fg="muted", font="small", width=70))
        self._filters = frame(form_panel)
        hline(self._filters, "rule2").pack(fill="x")
        flow = Flow(self._filters, gap=12)
        flow.pack(fill="x", padx=S(20), pady=S(12))
        flow.add(label(flow, "Disk image", fg="muted"))
        self._image = tk.StringVar()
        self._image_box = ttk.Combobox(flow, textvariable=self._image, state="readonly", width=36, font=F["body"])
        self._image_box.bind("<<ComboboxSelected>>", lambda _e: self._render())
        flow.add(self._image_box)
        flow.add(label(flow, "Scope", fg="muted"), extra_gap=12)
        self._scope = Segmented(flow, (("file_hashing_ms", "Readable files"), ("evidence_ms", "Evidence source")),
                                lambda _k: self._render())
        flow.add(self._scope)
        self._message = WrapLabel(self, "", fg="muted", bg="paper", font="small")
        self._empty = Panel(self)
        WrapLabel(self._empty, "Choose the trial results file and select Analyze trials. Results appear here in the "
                               "same four views as the benchmark.", fg="muted", font="body", anchor="center",
                  justify="center").pack(fill="x", padx=S(20), pady=S(30))
        self._results = ResultsView(self, page, "autopsy_trials")

    def _browse_csv(self):
        path = filedialog.askopenfilename(title="Select the Autopsy trial results",
                                          initialdir=str(TRIALS_DEFAULT_DIR) if TRIALS_DEFAULT_DIR.is_dir() else None,
                                          filetypes=[("CSV files", "*.csv"), ("All files", "*.*")])
        if path:
            self._csv.set(path)

    def _browse_lists(self):
        folder = filedialog.askdirectory(title="Select the folder with the per-file lists (_files.csv)")
        if folder:
            self._lists.set(folder)

    def _analyze(self):
        if self.page.guard_busy():
            return
        csv_path = self._csv.get().strip()
        if not csv_path or not os.path.isfile(csv_path):
            messagebox.showwarning("Trial results not found", "Choose the trial results CSV written by the Autopsy "
                                                              "module.")
            return
        lists_dir = self._lists.get().strip()
        self.page.busy = True
        self._go.set_enabled(False)

        def work(progress, cancel):
            rows = read_autopsy_trials(csv_path)
            analysis = analyze_autopsy_trials(rows)
            groups = None
            if lists_dir and os.path.isdir(lists_dir):
                lists = sorted(str(p) for p in Path(lists_dir).rglob("*_files.csv"))
                groups = read_autopsy_file_lists(lists) if lists else {"data_sources": {}, "skipped": []}
                groups["count"] = len(lists)
            return rows, analysis, groups

        BackgroundTask(self, work, on_progress=lambda m, f: None, on_done=self._done, on_error=self._error)
        self.page.status("Analyzing the trial results")

    def _done(self, result):
        self.page.busy = False
        self._go.set_enabled(True)
        self._rows, self._analysis, self._groups = result
        images = [d["data_source"] for d in self._analysis.get("data_sources", [])]
        if not images:
            self._filters.pack_forget()
            self._results.pack_forget()
            self._empty.pack(fill="x")
            excluded = self._analysis.get("excluded_runs", [])
            if excluded:
                reasons = sorted({sanitize(e.get("reason", "")) for e in excluded})
                text = ("All %s in this file were left out of the analysis: %s." % (
                    plural(len(excluded), "run"), "; ".join(reasons)))
            else:
                text = ("No measured trials were found in this file. Runs need a trial number above 0 in the "
                        "module settings.")
            self._message.configure(text=text)
            self._message.pack(fill="x", pady=(0, S(12)), before=self._empty)
            return
        self._image_box.configure(values=images)
        if self._image.get() not in images:
            self._image.set(images[0])
        self._filters.pack(fill="x")
        notes = ["%s analyzed from %s." % (plural(len(self._rows), "run"), os.path.basename(self._csv.get()))]
        if self._groups is not None:
            notes.append("%s found%s." % (plural(self._groups.get("count", 0), "per-file list"),
                                         ", %d could not be used (written by an older module version)"
                                         % len(self._groups["skipped"]) if self._groups.get("skipped") else ""))
        self._message.configure(text=" ".join(notes))
        self._message.pack(fill="x", pady=(0, S(12)), before=self._empty if self._empty.winfo_manager()
                           else self._results)
        self._render()
        self.page.status("Trial results analyzed")

    def _render(self):
        if not self._analysis:
            return
        model = model_from_autopsy(self._analysis, self._rows, self._image.get(), self._scope.value, self._groups)
        if model is None:
            self._results.pack_forget()
            self._empty.pack(fill="x")
            return
        self._empty.pack_forget()
        self._results.set_model(model)
        self._results.pack(fill="x")

    def _error(self, message, trace):
        self.page.busy = False
        self._go.set_enabled(True)
        self.page.report_error("Could not analyze the trial results: " + message, trace)


# ─────────────────────────────────────────────────────────────────────────────
# About
# ─────────────────────────────────────────────────────────────────────────────

class AboutPage(Page):
    title = "About"
    subtitle = ("Optimized BLAKE3 speeds up evidence hashing by changing how files are read and passed to the "
                "BLAKE3 engine. The algorithm is unchanged, so every hash is a standard BLAKE3-256 value.")

    def __init__(self, parent, app):
        super().__init__(parent, app)
        cards = frame(self.body, bg="paper")
        cards.pack(fill="x", pady=(0, S(18)))
        self._cards = []
        cores = physical_cpu_count()
        for kind, title, text in (
            ("buffer", "Adaptive buffer sizing", "Each file is read with a buffer sized to it, from 64 KiB for small "
                                                 "files up to 16 MiB for files of 1 GiB or larger."),
            ("batch", "Small-file batching", "Files under %s are sent to the engine up to %d at a time, which removes "
                                             "most of the per-file overhead. Each file keeps its own hash."
             % (LIMIT_TEXT, BATCH_WINDOW)),
            ("threads", "Multithreading", "Files of %s or larger are hashed in parallel on all %d physical CPU cores. "
                                          "Smaller files stay on one thread, where extra threads cost more than they "
                                          "save." % (LIMIT_TEXT, cores)),
        ):
            card = frame(cards, highlightthickness=1, highlightbackground=P["rule"])
            diagram = Diagram(card, kind)
            diagram.pack(anchor="w", padx=S(20), pady=(S(18), S(12)))
            label(card, title, fg="ink", font="h2").pack(anchor="w", padx=S(20))
            WrapLabel(card, text, fg="muted", font="body").pack(fill="x", padx=S(20), pady=(S(5), S(18)))
            self._cards.append(card)
        self._card_cols = 0
        cards.bind("<Configure>", lambda e: self._layout_cards(cards, e.width), add="+")

        computer = Panel(self.body)
        PanelHeader(computer, "This computer")
        facts = frame(computer)
        facts.pack(fill="x", padx=S(20), pady=(S(8), S(12)))
        facts.columnconfigure(1, weight=1)
        info = system_summary()
        for row, (name, value) in enumerate((
            ("Processor", "%s, %d physical cores, %d threads" % (info["cpu_model"], info["physical_cores"],
                                                                 info["logical_threads"])),
            ("Memory", "%s GB" % info["memory_gib"] if info["memory_gib"] else "Unknown"),
            ("CPU instruction set", "%s, selected automatically and identical in every configuration"
             % info["simd_tier"].split(" (")[0].split(" capable")[0]),
            ("BLAKE3 library", "blake3 %s, the official package" % info["blake3_package_version"]),
        )):
            label(facts, name, fg="muted").grid(row=row, column=0, sticky="nw", pady=S(5), padx=(0, S(24)))
            WrapLabel(facts, value, fg="soft", font="body").grid(row=row, column=1, sticky="ew", pady=S(5))

        pages = Panel(self.body)
        PanelHeader(pages, "What each page does")
        grid = frame(pages)
        grid.pack(fill="x", padx=S(20), pady=(S(8), S(14)))
        grid.columnconfigure(1, weight=1)
        for row, (name, text) in enumerate((
            ("Hash files", "Hashes files, folders and disk images with Optimized BLAKE3, optionally also Standard "
                           "BLAKE3, SHA-256 and MD5, and saves the hash list as an Excel workbook."),
            ("Performance", "Runs each technique on its own and all together over repeated trials on this computer, "
                            "or analyzes the trials recorded by the Autopsy module."),
            ("Correctness", "Checks the published BLAKE3 test vectors, agreement with baseline BLAKE3 under every "
                            "setting, and the collision, avalanche, distribution and deterministic output tests."),
        )):
            label(grid, name, fg="ink", font="body_b").grid(row=row, column=0, sticky="nw", pady=S(5), padx=(0, S(24)))
            WrapLabel(grid, text, fg="soft", font="body").grid(row=row, column=1, sticky="ew", pady=S(5))

    def _layout_cards(self, parent, width: int):
        cols = 3 if width >= S(820) else 1
        if cols == self._card_cols:
            return
        self._card_cols = cols
        for col in range(3):
            parent.columnconfigure(col, weight=1 if col < cols else 0, uniform="card" if col < cols else "")
        for index, card in enumerate(self._cards):
            if cols == 3:
                card.grid(row=0, column=index, sticky="nsew", padx=(0 if index == 0 else S(9), 0 if index == 2 else S(9)),
                          pady=0)
            else:
                card.grid(row=index, column=0, sticky="nsew", padx=0, pady=(0, S(12)))


class Diagram(tk.Canvas):
    """Small illustration of a technique."""

    def __init__(self, parent, kind: str):
        super().__init__(parent, width=S(120), height=S(42), bg=P["panel"], highlightthickness=0, bd=0)
        self._kind = kind
        _CANVASES.append(self)
        self.redraw()

    def redraw(self):
        self.delete("all")
        self.configure(bg=P["panel"])
        h, colour = S(42), P["seal_bar"]
        if self._kind == "buffer":
            for i, height in enumerate((8, 14, 20, 28, 35, 42)):
                x = i * S(11)
                self.create_rectangle(x, h - S(height), x + S(8), h, fill=colour, outline="")
        elif self._kind == "batch":
            for i in range(3):
                x = i * S(40)
                self.create_rectangle(x, S(12), x + S(36), S(30), fill=colour, outline="")
                for j in range(1, 4):
                    self.create_line(x + S(9) * j, S(12), x + S(9) * j, S(30), fill=P["panel"])
        else:
            for i in range(6):
                x = i * S(19)
                self.create_rectangle(x, 0, x + S(15), h, fill=colour, outline="")


# ─────────────────────────────────────────────────────────────────────────────
# Application shell
# ─────────────────────────────────────────────────────────────────────────────

NAVIGATION = (("hash", "Hash files", HashPage), ("perf", "Performance", PerformancePage),
              ("correct", "Correctness", CorrectnessPage), ("about", "About", AboutPage))

_REMAP_OPTIONS = (
    "background", "foreground", "activebackground", "activeforeground", "highlightbackground",
    "highlightcolor", "insertbackground", "selectbackground", "selectforeground", "selectcolor",
    "disabledforeground", "readonlybackground", "disabledbackground", "buttonbackground", "troughcolor",
)


def apply_styles(style: ttk.Style) -> None:
    style.theme_use("clam")
    style.configure(".", background=P["paper"], foreground=P["text"], font=F["body"], bordercolor=P["rule"],
                    lightcolor=P["panel"], darkcolor=P["panel"], troughcolor=P["well"], focuscolor=P["seal"])
    style.configure("B3.Treeview", background=P["panel"], fieldbackground=P["panel"], foreground=P["text"],
                    rowheight=S(30), borderwidth=0, font=F["body"])
    style.configure("B3.Treeview.Heading", background=P["well"], foreground=P["muted"], font=F["small_b"],
                    relief="flat", padding=(S(12), S(7)), borderwidth=0)
    style.map("B3.Treeview.Heading", background=[("active", P["hover"])])
    style.map("B3.Treeview", background=[("selected", P["select"])], foreground=[("selected", P["ink"])])
    style.layout("B3.Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
    for orient in ("Vertical", "Horizontal"):
        style.configure("%s.TScrollbar" % orient, background=P["rule"], troughcolor=P["paper"],
                        bordercolor=P["paper"], arrowcolor=P["muted"], lightcolor=P["rule"], darkcolor=P["rule"],
                        gripcount=0, arrowsize=S(11))
        style.map("%s.TScrollbar" % orient, background=[("active", P["faint"])])
    style.configure("B3.Horizontal.TProgressbar", troughcolor=P["track"], background=P["ok"],
                    bordercolor=P["track"], lightcolor=P["ok"], darkcolor=P["ok"], thickness=S(5))
    style.configure("TCombobox", fieldbackground=P["field"], background=P["field"], foreground=P["text"],
                    arrowcolor=P["muted"], bordercolor=P["field_line"], lightcolor=P["field"],
                    darkcolor=P["field"], padding=(S(6), S(4)))
    style.map("TCombobox", fieldbackground=[("readonly", P["field"])], foreground=[("readonly", P["text"])],
              selectbackground=[("readonly", P["field"])], selectforeground=[("readonly", P["text"])])


class Blake3App(tk.Tk):
    def __init__(self) -> None:
        # If start-up stalls, print where every thread is after 25 s (cancelled once the window is up).
        try:
            faulthandler.dump_traceback_later(25, exit=False)
        except Exception:
            pass
        startup_note("creating the window")
        enable_dpi_awareness()
        super().__init__()
        setup_scaling(self)
        setup_fonts(self)
        self.settings = load_settings()
        SteadyClock(self.settings).restore_leftover()      # undo a run that ended in a crash
        # The app always opens in the light theme; the theme button switches to dark for the session.
        self.theme = "light"
        P.clear()
        P.update(THEMES[self.theme])
        self.worker_pool = None
        self._closing = False
        self._pool_paused = False
        self.title(TOOL_NAME)
        screen_w, screen_h = self.winfo_screenwidth(), self.winfo_screenheight()
        width = min(S(1360), int(screen_w * 0.9))
        height = min(S(900), int(screen_h * 0.85))
        self.geometry("%dx%d+%d+%d" % (width, height, max(0, (screen_w - width) // 2),
                                       max(0, (screen_h - height) // 3)))
        self.minsize(min(S(720), screen_w - 40), min(S(520), screen_h - 80))
        self.configure(bg=P["paper"])
        self.style = ttk.Style(self)
        apply_styles(self.style)
        self.status_var = tk.StringVar(value="Ready")
        self.pages: Dict[str, Page] = {}
        self._nav: Dict[str, Tuple[tk.Label, tk.Frame]] = {}
        self._current = ""
        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)
        self._build_top()
        content = frame(self, bg="paper")
        content.grid(row=1, column=0, sticky="nsew")
        content.rowconfigure(0, weight=1)
        content.columnconfigure(0, weight=1)
        for key, title, cls in NAVIGATION:
            startup_note("building the %s page" % title)
            page = cls(content, self)
            page.grid(row=0, column=0, sticky="nsew")
            self.pages[key] = page
        self._build_status()
        self.bind_all("<MouseWheel>", self._wheel, add="+")
        self.bind_all("<Button-4>", lambda e: self._wheel(e, -1), add="+")
        self.bind_all("<Button-5>", lambda e: self._wheel(e, 1), add="+")
        self.show("hash")
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self._bring_to_front()
        # Ctrl+C in the terminal closes the app. Tk's event loop does not return to Python
        # while it waits, so a short heartbeat gives the interrupt a chance to run.
        try:
            signal.signal(signal.SIGINT, lambda *_a: self.after(0, self._on_close))
        except (ValueError, OSError):
            pass
        self._heartbeat()
        self.after(200, self._window_ready)
        threading.Thread(target=self._start_worker_pool, daemon=True).start()

    def _window_ready(self):
        try:
            faulthandler.cancel_dump_traceback_later()
        except Exception:
            pass
        startup_note("window is open")
        print("%s is running. Close its window, or press Ctrl+C here, to quit." % TOOL_NAME, flush=True)

    def _bring_to_front(self):
        """Open in front of the editor or terminal that started the app."""
        try:
            self.deiconify()
            self.lift()
            self.attributes("-topmost", True)
            self.after(800, lambda: self.attributes("-topmost", False))
            self.focus_force()
        except tk.TclError:
            pass

    def toast(self, text: str, seconds: float = 2.4) -> None:
        """A short floating message at the bottom of the window, for example after copying."""
        try:
            if getattr(self, "_toast", None) is not None:
                self._toast.destroy()
                self.after_cancel(self._toast_job)
        except (tk.TclError, ValueError):
            pass
        box = tk.Frame(self, bg=P["ink"])
        tk.Label(box, text="✓  " + text, bg=P["ink"], fg=P["panel"], font=F["body_b"], padx=S(18),
                 pady=S(10)).pack()
        box.place(relx=0.5, rely=1.0, y=-S(46), anchor="s")
        box.lift()
        self._toast = box
        self._toast_job = self.after(int(seconds * 1000), lambda b=box: b.destroy())

    def _heartbeat(self):
        if not self._closing:
            self.after(250, self._heartbeat)

    # top bar
    def _build_top(self):
        bar = tk.Frame(self, bg=P["top"], height=S(76))
        bar.grid(row=0, column=0, sticky="ew")
        bar.pack_propagate(False)
        mark = tk.Frame(bar, bg=P["top"])
        mark.pack(side="left", padx=(S(30), S(36)))
        tk.Label(mark, text=TOOL_SHORT_NAME, bg=P["top"], fg=P["top_title"], font=F["brand"]).pack(anchor="w")
        self._subtitle = tk.Label(mark, text=TOOL_SUBTITLE, bg=P["top"], fg=P["top_sub"], font=F["sub"])
        self._subtitle.pack(anchor="w")
        nav = tk.Frame(bar, bg=P["top"])
        nav.pack(side="left", fill="y")
        for key, title, _cls in NAVIGATION:
            cell = tk.Frame(nav, bg=P["top"])
            cell.pack(side="left", fill="y")
            text = tk.Label(cell, text=title, bg=P["top"], fg=P["top_text"], font=F["nav"], padx=S(18),
                            cursor="hand2", takefocus=1)
            text.pack(side="top", fill="both", expand=True)
            line = tk.Frame(cell, bg=P["top"], height=S(3))
            line.pack(side="bottom", fill="x")
            for widget in (cell, text):
                widget.bind("<Button-1>", lambda _e, k=key: self.show(k))
            text.bind("<Return>", lambda _e, k=key: self.show(k))
            text.bind("<Enter>", lambda _e, k=key: self._nav_hover(k, True))
            text.bind("<Leave>", lambda _e, k=key: self._nav_hover(k, False))
            self._nav[key] = (text, line)
        self._theme_btn = tk.Label(bar, text="", bg=P["top"], fg=P["top_text"], font=F["body"], padx=S(16),
                                   pady=S(7), cursor="hand2", highlightthickness=1,
                                   highlightbackground=P["top_line"], takefocus=1)
        self._theme_btn.pack(side="right", padx=S(24))
        self._theme_btn.bind("<Button-1>", lambda _e: self.toggle_theme())
        self._theme_btn.bind("<Return>", lambda _e: self.toggle_theme())
        self._update_theme_label()
        bar.bind("<Configure>", lambda e: self._top_layout(e.width), add="+")

    def _top_layout(self, width: int):
        if width < S(880):
            self._subtitle.pack_forget()
        elif not self._subtitle.winfo_ismapped():
            self._subtitle.pack(anchor="w")

    def _paint_nav(self):
        for key, (text, line) in self._nav.items():
            on = key == self._current
            text.configure(fg=P["top_title"] if on else P["top_text"], font=F["nav_on"] if on else F["nav"])
            line.configure(bg=P["top_on"] if on else P["top"])

    def _nav_hover(self, key: str, entering: bool):
        if key != self._current:
            self._nav[key][0].configure(fg=P["top_title"] if entering else P["top_text"])

    def show(self, key: str) -> None:
        self._current = key
        self.pages[key].tkraise()
        self._paint_nav()

    def _wheel(self, event, units: Optional[int] = None):
        widget = self.winfo_containing(event.x_root, event.y_root)
        probe = widget
        while probe is not None:
            if isinstance(probe, (ttk.Treeview, tk.Text, ttk.Combobox)):
                return
            probe = getattr(probe, "master", None)
        if units is None:
            delta = event.delta
            units = -int(delta / 120) if abs(delta) >= 120 else (-1 if delta > 0 else 1)
        page = self.pages.get(self._current)
        if page is not None:
            page.scroller.scroll(units)

    # status bar
    def _build_status(self):
        bar = tk.Frame(self, bg=P["panel"], highlightthickness=1, highlightbackground=P["rule"])
        bar.grid(row=2, column=0, sticky="ew")
        dot = tk.Canvas(bar, width=S(8), height=S(8), bg=P["panel"], highlightthickness=0)
        dot.create_oval(0, 0, S(7), S(7), fill=P["ok"], outline="", tags=("dot",))
        dot.pack(side="left", padx=(S(16), S(8)))
        self._dot = dot
        tk.Label(bar, textvariable=self.status_var, bg=P["panel"], fg=P["muted"], font=F["small"],
                 anchor="w").pack(side="left", pady=S(5))
        link = tk.Label(bar, text="Open results folder", bg=P["panel"], fg=P["seal"], font=F["small"],
                        cursor="hand2")
        link.pack(side="right", padx=S(16))
        link.bind("<Button-1>", lambda _e: open_folder(RESULTS_DIR))

    # worker pool for small-file batching
    def _start_worker_pool(self):
        try:
            pool = make_app_worker_pool()
        except Exception:
            return  # hashing still works; batching then uses a temporary pool
        if self._closing or self._pool_paused:
            pool.shutdown(wait=False, cancel_futures=True)
        else:
            self.worker_pool = pool

    def pause_worker_pool(self):
        """Close the idle pool while the benchmark measures: its processes hold memory that the
        file cache needs, and the benchmark process starts the engine's own workers."""
        self._pool_paused = True
        old, self.worker_pool = self.worker_pool, None
        if old is not None:
            try:
                old.shutdown(wait=True, cancel_futures=True)
            except Exception:
                pass

    def resume_worker_pool(self):
        self._pool_paused = False
        if self.worker_pool is None and not self._closing:
            threading.Thread(target=self._start_worker_pool, daemon=True).start()

    def reset_worker_pool(self):
        old, self.worker_pool = self.worker_pool, None
        if old is not None:
            try:
                old.shutdown(wait=False, cancel_futures=True)
            except Exception:
                pass
        threading.Thread(target=self._start_worker_pool, daemon=True).start()

    def _on_close(self):
        self._closing = True
        for task in list(_CHILD_TASKS):
            try:
                task.terminate()
            except Exception:
                pass
        SteadyClock(self.settings).restore_leftover()
        if self.worker_pool is not None:
            try:
                self.worker_pool.shutdown(wait=False, cancel_futures=True)
            except Exception:
                pass
        self.destroy()

    # theme
    def _update_theme_label(self):
        self._theme_btn.configure(text="Dark theme" if self.theme == "light" else "Light theme")

    def toggle_theme(self) -> None:
        old, new = self.theme, ("dark" if self.theme == "light" else "light")
        mapping = {THEMES[old][k].lower(): THEMES[new][k] for k in THEMES[old]}
        P.clear()
        P.update(THEMES[new])
        self.theme = new
        self._remap(self, mapping)
        apply_styles(self.style)
        for table in list(_TREES):
            try:
                table.style_tags()
            except tk.TclError:
                _TREES.remove(table)
        for canvas in list(_CANVASES):
            try:
                canvas.redraw()
            except tk.TclError:
                _CANVASES.remove(canvas)
        self._dot.itemconfigure("dot", fill=P["ok"])
        self._paint_nav()
        for page in self.pages.values():
            if page.tabs is not None:
                page.tabs._paint()
        self._update_theme_label()


    def _remap(self, widget, mapping):
        for option in _REMAP_OPTIONS:
            try:
                value = str(widget.cget(option)).lower()
            except (tk.TclError, ValueError):
                continue
            if value in mapping:
                try:
                    tk.Misc.configure(widget, {option: mapping[value]})
                except tk.TclError:
                    pass
        for child in widget.winfo_children():
            self._remap(child, mapping)


if __name__ == "__main__":
    multiprocessing.freeze_support()
    Blake3App().mainloop()
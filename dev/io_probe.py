"""Where does the time go when one disk image is hashed? (run from the dev folder)

    python io_probe.py C:\\Users\\Ferdinand\\Desktop\\RM#1.dd

Times, on this computer and outside Autopsy, every way the engine can read and
hash one large file, so the fastest one can be chosen with evidence instead of
guesses. Each test runs twice; the second run shows the effect of the file cache.
Nothing is written; the digests of every BLAKE3 test must match.
"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import blake3                                   # noqa: E402
import optimized_blake3 as e                    # noqa: E402

if len(sys.argv) > 1:
    path = Path(sys.argv[1]).resolve()
else:                                           # e.g. started with the editor's Run button
    path = Path.home() / "Desktop" / "RM#1.dd"
    if not path.is_file():
        raise SystemExit("Give the disk image to test: python io_probe.py <path to image>")
    print("No image given; using %s" % path)
size = path.stat().st_size
GIB = 1024 ** 3
block = e.adaptive_chunk_size(size)
depth = e.direct_read_queue(block) or 4
cores = e.physical_cpu_count()
free = e.available_memory_bytes() or 0
print("File %s: %.2f GiB | %d physical cores | %.1f GiB free memory | buffer %d MiB | %d reads in flight"
      % (path.name, size / GIB, cores, free / GIB, block // e.MIB, depth))
print("Engine fingerprint %s\n" % e.engine_fingerprint()[:8])


def run(label, fn):
    times, result = [], None
    for _ in range(2):
        started = time.perf_counter()
        result = fn()
        times.append(time.perf_counter() - started)
    print("%-58s %6.2f s %6.2f s   best %5.2f GiB/s"
          % (label, times[0], times[1], size / min(times) / GIB))
    return result


class NoHash:
    def update(self, _data):
        pass


def read_1mib():
    view = memoryview(bytearray(e.MIB))
    with open(path, "rb", buffering=0) as source:
        while source.readinto(view):
            pass


def read_queued(unbuffered):
    def go():
        assert e._queued_read_update(NoHash(), path, size, block, depth, unbuffered=unbuffered) == size
    return go


def optimized_queued(unbuffered):
    def go():
        saved = e.DIRECT_READ_UNBUFFERED
        e.DIRECT_READ_UNBUFFERED = unbuffered
        try:
            return e.hash_file_queued(path, e.CONFIGS_BY_KEY["optimized"])
        finally:
            e.DIRECT_READ_UNBUFFERED = saved
    return go


print("READING ONLY (no hashing)                                   run 1   run 2")
run("1 MiB reads, one at a time (how Standard reads)", read_1mib)
run("cached queued reads, %d in flight" % depth, read_queued(False))
if e._IS_WINDOWS:
    try:
        run("unbuffered queued reads, %d in flight" % depth, read_queued(True))
    except Exception as exc:
        print("unbuffered queued reads FAILED: %s" % exc)

print("\nHASHING THE FILE")
results = {
    "Standard BLAKE3 (1 MiB reads, 1 thread)": run(
        "Standard BLAKE3 (1 MiB reads, 1 thread)", lambda: e.hash_file_config(path, "baseline")),
    "Optimized, memory-mapped / background read": run(
        "Optimized, memory-mapped / background read", lambda: e.hash_file_config(path, "optimized")),
    "Optimized, cached queued reads": run("Optimized, cached queued reads", optimized_queued(False)),
}
if e._IS_WINDOWS:
    results["Optimized, unbuffered queued reads"] = run(
        "Optimized, unbuffered queued reads", optimized_queued(True))

print("\nHASHING SPEED FROM MEMORY (the upper limit, no reading at all)")
sample = bytearray(min(size, 1 * GIB))
with open(path, "rb", buffering=0) as source:
    source.readinto(sample)
for threads in (1, cores):
    started = time.perf_counter()
    blake3.blake3(sample, max_threads=threads).digest()
    elapsed = time.perf_counter() - started
    print("BLAKE3 on %d thread%-3s %42.2f GiB/s" % (threads, "" if threads == 1 else "s",
                                                    len(sample) / elapsed / GIB))

print("\nCHECKS")
digests = {name: r.digest for name, r in results.items()}
for name, r in results.items():
    print("%-45s %s  %s%s" % (name, r.status, r.io_strategy, (" | " + r.error) if r.error else ""))
print("All BLAKE3 digests identical: %s" % (len(set(digests.values())) == 1 and all(digests.values())))
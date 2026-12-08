# Optimized BLAKE3 — Forensic Hashing Toolkit

> **Thesis:** *Performance Optimization for BLAKE3 for Multi-Format File Hashing in Digital Forensic Investigations*
>
> An optimization **for** BLAKE3, not **of** BLAKE3: the way files are read, grouped and scheduled is
> optimized; the BLAKE3 algorithm, its tree structure and constants are unchanged.

The code implements thesis Chapter 3:

| Part | Files | Thesis |
|---|---|---|
| Optimized BLAKE3 hashing engine | `dev/optimized_blake3.py` → `optimized_blake3_hasher.exe` | Section 3.4, Figure 3, Tables 6–7 |
| Autopsy ingest module (evaluated system) | `autopsy_plugin/BLAKE3_Autopsy_Module/` | Sections 3.4–3.5, Figure 4, Table 8 |
| Statistics and trial analysis | `dev/benchmark_blake3.py` | Section 3.5, Equations 1–19 |
| Hash-behaviour tests | `dev/blake3_validation.py` | Section 3.5 (collision, avalanche, distribution, deterministic) |
| Standalone application (supplementary) | `main_app.py` | everyday hashing and in-app evaluation |

## Optimization policy (Table 7)

| Input size | Reusable buffer | Native BLAKE3 threads | Autopsy transfer |
|---|---:|---|---|
| below 512 KiB | 64 KiB | one | eligible for batching |
| 512 KiB – below 4 MiB | 256 KiB | one | eligible for batching |
| 4 MiB – below 32 MiB | 512 KiB | one | eligible for batching |
| 32 MiB – below 128 MiB | 2 MiB | detected physical cores | individual |
| 128 MiB – below 1 GiB | 8 MiB | detected physical cores | individual |
| 1 GiB and above | 16 MiB | detected physical cores | individual |

Batches hold up to 32 files below 32 MiB; each file keeps its own hasher and digest. The engine
allocates one buffer per size and refills it with `readinto()` through a `memoryview`. Native SIMD
dispatch is identical in every configuration and is not a studied technique.

## Configurations (Table 8)

Selected per ingest job in the module's settings panel (or with `BLAKE3_CONFIGURATION`):

| Code | Input buffer | Small-file batching | Native threads |
|---|---|---|---|
| C0 Baseline BLAKE3 | fixed 1 MiB | no | one |
| C1 Buffer sizing only | adaptive (Table 7) | no | one |
| C2 Batching only | fixed 1 MiB | files below 32 MiB | one |
| C3 Threading only | fixed 1 MiB | no | physical cores at 32 MiB and above |
| C4 Full optimized implementation | adaptive (Table 7) | files below 32 MiB | physical cores at 32 MiB and above |
| R1 MD5 | fixed 1 MiB | no | n/a |
| R2 SHA-256 | fixed 1 MiB | no | n/a |

## Running the Autopsy trials

1. Build the engine (Python 3.14, blake3 1.0.8) and install the module — see `dev/README.md`.
2. Set Autopsy's file ingest threads to a fixed value (Tools → Options → Ingest) and keep it for
   every run; the report and the trials CSV record it.
3. For each disk image and each trial block 1–30, run every configuration once in a rotated
   order: add the image as a data source, enable **Optimized BLAKE3 Hasher**, choose the
   configuration and trial block in its settings, and start ingest.
4. Each run appends one row to `%USERPROFILE%\BLAKE3_Trials\autopsy_trials.csv`
   (`BLAKE3_TRIALS_CSV` overrides the path) and writes an HTML/JSON report to the case Reports folder.
5. Analyze:

```bash
cd dev
python benchmark_blake3.py autopsy %USERPROFILE%\BLAKE3_Trials\autopsy_trials.csv --output ../results
```

The analysis reports, per disk image and separately for the readable files and the complete
evidence source: mean, SD, 95 % CI (t critical value) and CV of each configuration (Eq. 7–10);
C1–C4 against C0 on trials paired by block, with Shapiro–Wilk on the paired differences, then a
paired t-test (normal) or Wilcoxon signed-rank test, Holm correction over the four comparisons,
speedup and percent reduction (Eq. 3–4), effect size d_z (Eq. 12) and the parallel portion implied
by Amdahl's Law (Eq. 11). Runs with trial block 0 are excluded, and so are tuning runs
(buffer settings other than Table 7) and runs that needed an engine restart or a batch re-send
(listed under `excluded_runs`); the analysis warns when the runs of an image mix engine builds,
thread counts or numbers of files hashed.

Verification passes (baseline BLAKE3, MD5, SHA-256 in separate full passes after hashing) give
digest agreement (Eq. 13); completeness (Eq. 14) compares the files reported with the readable
files of the data source in the case database. Turning the passes off in the settings shortens
timing trials; they never change the timed hashing pass.

## Hash-behaviour tests

```bash
cd dev
python blake3_validation.py --output verification.json
```

V1–V3 are supporting correctness checks (official vectors, an independent pure-Python BLAKE3,
consistency across every buffer, thread count, configuration and engine profile). H1–H4 are the
Section 3.5 tests, computed through the optimized engine: collisions among 10,000 digests (Eq. 17),
avalanche over 1,000 random inputs with one bit flipped (Eq. 15), chi-square of the digest byte
values (Eq. 16) and ten repetitions per input (Eq. 18). They are supporting observations, not a
cryptographic audit.

## Standalone application (supplementary)

```bash
pip install -r requirements.txt
python main_app.py
```

Five pages, all visible:

| Page | What it is for |
|---|---|
| **Hash Files** | Hash files or folders with Optimized BLAKE3 (optional Standard BLAKE3, SHA-256, MD5); disk images are hashed as one file **and** (option, on by default) every file inside them is hashed; save a `.b3` hash list and CSV/JSON report; re-check files against a saved list, including files inside images. |
| **Technique Evaluation** | Each optimization on its own and together (Table 8: C0, C1 buffer sizing only, C2 batching only, C3 threading only, C4 all, R1 MD5, R2 SHA-256) on a set of evidence files or **the files inside disk images** ("Add disk image…", like an Autopsy data source), through the same engine data stream as the Autopsy module; rotated order, 30 trials, Section 3.5 statistics, speed by file size. |
| **Correctness Verification** | V1–V3 correctness checks and the H1–H4 hash-behaviour tests. |
| **Overview** | The three techniques, the configurations, what is kept constant, this computer. |
| **Methodology** | Equations 1–19 and the statistical analysis plan (exportable as Markdown). |

Native SIMD is chosen automatically by the BLAKE3 library and is identical in every configuration;
it is not a studied technique (Section 1.5), so there is no "SIMD only" configuration.

## Disk images

`dev/disk_image.py` reads the files inside forensic disk images with The Sleuth Kit (`pytsk3`, the
library Autopsy is built on) and libewf (`libewf-python`), both in `requirements.txt`:

- **Images:** raw (`.dd .img .raw .bin .iso`), split raw (`.001`, `.002`, …) and E01 (all segments).
- **Volumes:** every partition (named `vol2`, `vol3`, … as in Autopsy); an image without a partition
  table is read as one file system (NTFS, FAT/exFAT, ext2/3/4, HFS+, ISO 9660, … as supported by TSK).
- **Files:** allocated files, deleted files whose content is still referenced, orphan files,
  file-system metadata files (`$MFT`, `$FAT1`, …) and NTFS alternate data streams.
- **Skipped (counted):** directories and unallocated space, as in the Autopsy module. File slack and
  carved files are not produced.
- A file inside an image is named `<image>::<path>`, e.g. `usb.dd::/vol2/DOCS/REPORT.PDF`, in
  results, reports and `.b3` hash lists. Each file is streamed to the same engine as the Autopsy
  module (Optimized BLAKE3 = C4; Standard BLAKE3 = C0; SHA-256 = R2; MD5 = R1).

Without `pytsk3`, images are still hashed as single files and the app says what to install.

## Command line

```bash
cd dev
python optimized_blake3.py FILE_OR_FOLDER [...] [--extra blake3_standard sha256] [--save ../results]
python optimized_blake3.py usb.dd --inside-images --save ../results   # also the files inside the image
python optimized_blake3.py --check ../results/hashes_YYYYMMDD_HHMMSS.b3
python optimized_blake3.py --self-test
python benchmark_blake3.py autopsy TRIALS_CSV --output ../results
python benchmark_blake3.py trials FILES_FOLDERS_OR_IMAGES --trials 30 --output ../results
#   disk images are replaced by the files inside them; --image-as-file hashes the image file only
python blake3_validation.py [optional-file] --output verification.json
python dataset_tool.py manifest ../digital_evidence_dataset
python -m pytest -q tests
```

## Dataset guidance

Place evidence in `digital_evidence_dataset/` (git-ignored) and record its source in
`digital_evidence_dataset/sources.json`. The disk images of Table 2 should together cover many
small files (batching), a few very large files (multithreading) and a realistic mix of documents,
images, audio, video, executables and archives. Public sources include NIST CFReDS and Digital
Corpora. An E01 container hashed as a stored file is not the acquisition hash recorded inside it.

All tool names and the thesis title are set in one place (`TOOL_SHORT_NAME`, `TOOL_SUBTITLE`,
`THESIS_TITLE` near the top of `dev/optimized_blake3.py`).

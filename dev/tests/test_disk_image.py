"""Disk-image support: files inside raw, partitioned, split and E01 images.

The images are built by fat_image.py with known contents, so every digest is
checked against the bytes that were put into the image.
"""
import hashlib
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path

import blake3

sys.path.insert(0, str(Path(__file__).resolve().parent))
import disk_image  # noqa: E402
import fat_image  # noqa: E402
import optimized_blake3 as engine  # noqa: E402

MIB = 1024 * 1024
HAVE_TSK = disk_image.pytsk3 is not None


def _truth(files):
    """Expected content of each listed name (deleted FAT names lose their first letter)."""
    expected = {}
    for path, data, deleted in files:
        name = path.split("/")[-1]
        expected["_" + name[1:] if deleted else name] = data
    return expected


@unittest.skipUnless(HAVE_TSK, "pytsk3 is not installed")
class DiskImageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        root = Path(cls.temp.name)
        cls.files = fat_image.sample_files()
        cls.truth = _truth(cls.files)
        cls.raw = root / "usb.dd"
        cls.raw.write_bytes(fat_image.build_fat16(cls.files))
        cls.mbr = root / "disk.img"
        cls.mbr.write_bytes(fat_image.build_mbr_image(fat_image.build_fat16(cls.files, hidden_sectors=2048)))
        data = cls.raw.read_bytes()
        third = len(data) // 3
        cls.split = [root / "split.001", root / "split.002", root / "split.003"]
        for index, segment in enumerate(cls.split):
            segment.write_bytes(data[index * third:(index + 1) * third if index < 2 else None])

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def listing(self, path):
        image, entries, skipped = disk_image.list_contents(path)
        self.addCleanup(image.close)
        return image, entries, skipped

    # ── listing and reading ────────────────────────────────────────────────
    def test_recognises_image_names_and_segments(self):
        for name in ("a.dd", "a.IMG", "a.raw", "a.001", "a.E01", "a.iso"):
            self.assertTrue(disk_image.is_disk_image(name), name)
        self.assertFalse(disk_image.is_disk_image("report.pdf"))
        self.assertTrue(disk_image.is_later_segment(str(self.split[1])))
        self.assertFalse(disk_image.is_later_segment(str(self.split[0])))

    def test_lists_every_file_with_its_content(self):
        image, entries, skipped = self.listing(self.raw)
        by_name = {e.name: e for e in entries}
        for name, data in self.truth.items():
            self.assertIn(name, by_name)
            with by_name[name].open() as stream:
                self.assertEqual(stream.read(), data, name)
        self.assertEqual(by_name["REPORT.PDF"].inner_path, "/DOCS/REPORT.PDF")
        self.assertEqual(by_name["_LD.JPG"].kind, "deleted file")
        self.assertFalse(by_name["_LD.JPG"].allocated)
        self.assertEqual(by_name["$FAT1"].kind, "metadata file")
        self.assertEqual(skipped.get("directory"), 3)  # DOCS, PHOTOS, $OrphanFiles
        self.assertEqual(image.summary()["file_systems"][0]["type"], "FAT16")

    def test_partitioned_image_uses_autopsy_volume_names(self):
        image, entries, _skipped = self.listing(self.mbr)
        self.assertTrue(image.partition_table)
        self.assertEqual(image.file_systems[0][0], "vol2")
        self.assertEqual(image.file_systems[0][1], 2048 * 512)
        self.assertIn("/vol2/DOCS/REPORT.PDF", {e.inner_path for e in entries})

    def test_split_raw_image_reads_like_the_whole_image(self):
        _image, whole, _ = self.listing(self.raw)
        image, split, _ = self.listing(self.split[0])
        self.assertEqual(len(image.segments), 3)
        self.assertEqual([e.inner_path for e in split], [e.inner_path for e in whole])
        for a, b in zip(whole, split):
            with a.open() as one, b.open() as two:
                self.assertEqual(one.read(), two.read(), a.inner_path)

    def test_e01_code_path(self):
        """Exercises the E01 adapter with a stand-in for libewf serving the same bytes."""
        e01 = Path(self.temp.name) / "case.E01"
        e01.write_bytes(self.raw.read_bytes())

        class Handle:
            def open(self, names):
                self.file = open(names[0], "rb")

            def seek(self, offset):
                self.file.seek(offset)

            def read(self, size):
                return self.file.read(size)

            def get_media_size(self):
                return os.path.getsize(e01)

            def close(self):
                self.file.close()

        fake = types.SimpleNamespace(glob=lambda path: [path], handle=Handle)
        original = disk_image.pyewf
        disk_image.pyewf = fake
        try:
            image, entries, _ = self.listing(e01)
            self.assertEqual(image.size, os.path.getsize(e01))
            report = next(e for e in entries if e.name == "REPORT.PDF")
            with report.open() as stream:
                self.assertEqual(stream.read(), self.truth["REPORT.PDF"])
        finally:
            disk_image.pyewf = original

    def test_not_an_image(self):
        junk = Path(self.temp.name) / "junk.dd"
        junk.write_bytes(os.urandom(100_000))
        with self.assertRaises(disk_image.DiskImageError):
            disk_image.DiskImage(junk)

    def test_expand_inputs_replaces_images_by_their_files(self):
        folder = Path(self.temp.name) / "case_folder"
        folder.mkdir(exist_ok=True)
        (folder / "notes.txt").write_bytes(b"examiner notes")
        (folder / "usb.dd").write_bytes(self.raw.read_bytes())
        items, images, summaries = disk_image.expand_inputs([folder, self.split[0], self.split[1]])
        self.addCleanup(lambda: [i.close() for i in images])
        self.assertEqual(len(images), 2)  # usb.dd and split.001 (split.002 is part of it)
        local = [i for i in items if isinstance(i, str)]
        self.assertEqual([os.path.basename(p) for p in local], ["notes.txt"])
        self.assertEqual(summaries[0]["files"], len([i for i in items if not isinstance(i, str)]) // 2)

    # ── hashing through the engine ─────────────────────────────────────────
    def test_hash_image_contents_with_every_algorithm(self):
        result = disk_image.hash_image_contents(self.mbr, extra_algorithms=["blake3_standard", "sha256",
                                                                            "md5"])
        records = {r["name"]: r for r in result["files"]}
        for name, data in self.truth.items():
            record = records[name]
            self.assertEqual(record["status"], "ok", record)
            self.assertEqual(record["blake3"], blake3.blake3(data).hexdigest(), name)
            self.assertEqual(record["sha256"], hashlib.sha256(data).hexdigest(), name)
            self.assertEqual(record["md5"], hashlib.md5(data).hexdigest(), name)
            self.assertTrue(record["matches_standard"], name)
            self.assertTrue(record["path"].endswith("::" + record["inner_path"]))
        self.assertEqual(result["image"]["ok"], len(result["files"]))

    def test_files_of_32_mib_and_above_use_the_physical_cores(self):
        files = fat_image.sample_files(large=33 * MIB)
        image = Path(self.temp.name) / "large.img"
        image.write_bytes(fat_image.build_fat16(files, 48 * MIB, 8))
        result = disk_image.hash_image_contents(image)
        video = next(r for r in result["files"] if r["name"] == "VIDEO.MP4")
        self.assertEqual(video["blake3"], blake3.blake3(files[-1][1]).hexdigest())
        self.assertIn("%d threads" % engine.physical_cpu_count(), video["method"])

    def test_hash_files_job_and_hash_list_round_trip(self):
        report = disk_image.hash_with_image_contents([self.raw])
        names = [r["name"] for r in report["files"]]
        self.assertEqual(names[0], "usb.dd")  # the image file itself
        self.assertIn("REPORT.PDF", names)
        self.assertEqual(report["file_count"], len(report["files"]))
        self.assertEqual(report["disk_images"][0]["file_systems"][0]["type"], "FAT16")
        folder = Path(self.temp.name) / "lists"
        written = engine.write_hash_report(report, folder, "case")
        lines = Path(written["blake3"]).read_text(encoding="utf-8").splitlines()
        self.assertTrue(any("usb.dd::/DOCS/REPORT.PDF" in line for line in lines))
        self.assertTrue(engine.verify_hash_list(written["blake3"])["passed"])

    def test_hash_list_detects_a_changed_file_inside_the_image(self):
        copy = Path(self.temp.name) / "tamper.dd"
        copy.write_bytes(self.raw.read_bytes())
        report = disk_image.hash_with_image_contents([copy])
        folder = Path(self.temp.name) / "tamper_lists"
        written = engine.write_hash_report(report, folder, "case")
        data = bytearray(copy.read_bytes())
        offset = data.find(self.truth["REPORT.PDF"][:64])
        data[offset + 100] ^= 0xFF
        copy.write_bytes(bytes(data))
        checked = engine.verify_hash_list(written["blake3"])
        outcomes = {Path(r["path"].split("::")[-1]).name: r["outcome"] for r in checked["results"]}
        self.assertFalse(checked["passed"])
        self.assertEqual(outcomes["REPORT.PDF"], "mismatch")
        self.assertEqual(outcomes["NOTES.TXT"], "match")

    def test_technique_evaluation_on_the_files_inside_an_image(self):
        import benchmark_blake3
        items, images, _ = disk_image.expand_inputs([self.mbr])
        self.addCleanup(lambda: [i.close() for i in images])
        report = benchmark_blake3.run_configuration_trials(items, configurations=["C0", "C2", "C4", "R2"],
                                                          trials=3, warmups=0)
        self.assertEqual(report["workload"]["files"], len(items))
        self.assertEqual(report["workload"]["inside_disk_images"], [str(self.mbr.resolve())])
        self.assertTrue(all("::/vol2/" in p for p in report["file_paths"]))
        self.assertEqual([c["candidate"] for c in report["comparisons"]], ["C2", "C4"])

    def test_engine_sends_image_files_exactly_like_local_copies(self):
        image, entries, _ = self.listing(self.raw)
        folder = Path(self.temp.name) / "local_copies"
        folder.mkdir(exist_ok=True)
        local = []
        for entry in entries:
            path = folder / ("%03d_%s" % (len(local), entry.name.replace("$", "_")))
            with entry.open() as stream:
                path.write_bytes(stream.read())
            local.append(str(path))
        with engine.EngineSession() as session:
            for configuration in engine.TABLE8_CONFIGURATIONS:
                inside = session.hash_set(entries, configuration)
                copies = session.hash_set(local, configuration)
                for a, b in zip(inside, copies):
                    for key in ("digest", "chunk_size", "threads_used", "batch_size"):
                        self.assertEqual(a.get(key), b.get(key), (configuration["code"], key))


    def test_moved_folder_listed_once_under_its_real_path(self):
        """A stale deleted entry pointing to a live folder (as on NIST's RM#1.dd)."""
        image_path = Path(self.temp.name) / "moved.dd"
        image_path.write_bytes(fat_image.build_fat16(self.files, stale_folders=["DOCS"]))
        image, entries, skipped = self.listing(image_path)
        paths = [e.inner_path for e in entries]
        self.assertIn("/DOCS/REPORT.PDF", paths)                      # the allocated path wins
        self.assertFalse(any(p.startswith("/_OCS/") for p in paths))  # not the deleted entry
        self.assertEqual(len([p for p in paths if p.endswith("/REPORT.PDF")]), 1)
        # On FAT, TSK gives the stale entry its own address and lists nothing under it,
        # so there is no duplicate to count; on exFAT (RM#1.dd) the address is shared
        # and the duplicate is counted under "duplicate folder entry".

    def test_summary_explains_files_versus_image_size(self):
        result = disk_image.hash_image_contents(self.raw)
        summary = result["image"]
        self.assertEqual(summary["files_bytes"], sum(r["size_bytes"] for r in result["files"]))
        self.assertLess(summary["files_bytes"], summary["size_bytes"])
        self.assertIn("free space", summary["explanation"])


@unittest.skipUnless(HAVE_TSK, "pytsk3 is not installed")
class FolderPathTests(unittest.TestCase):
    """Path choice on a stand-in file system (no image needed)."""

    @staticmethod
    def _image(tree, root=2):
        tsk = disk_image.pytsk3
        DIR, REG = tsk.TSK_FS_META_TYPE_DIR, tsk.TSK_FS_META_TYPE_REG
        UNALLOC = int(tsk.TSK_FS_NAME_FLAG_UNALLOC)

        def item(name, addr, kind, deleted=False):
            info = types.SimpleNamespace(
                name=types.SimpleNamespace(name=name.encode(), flags=UNALLOC if deleted else 0),
                meta=types.SimpleNamespace(type=kind, addr=addr, flags=0, size=10))
            return types.SimpleNamespace(info=info, as_directory=lambda: listing(addr))

        def listing(addr):
            return [item(*child) for child in tree.get(addr, [])]

        fs = types.SimpleNamespace(info=types.SimpleNamespace(root_inum=root),
                                   open_dir=lambda path="/": listing(root))
        image = disk_image.DiskImage.__new__(disk_image.DiskImage)
        image.file_systems = [("", 0, fs, "TEST")]
        return image, DIR, REG

    def test_stale_entry_pointing_back_to_a_parent_keeps_its_children(self):
        # /A/E.TXT and /A/B/F.TXT, plus a deleted entry inside B that points back at A (a loop).
        tree = {}
        image, DIR, REG = self._image(tree)
        tree.update({2: [("A", 3, DIR)],
                     3: [("B", 4, DIR), ("E.TXT", 8, REG)],
                     4: [("_OLD", 3, DIR, True), ("F.TXT", 9, REG)]})
        skipped = {}
        paths = [e.inner_path for e in image.entries(alternate_streams=False, skipped=skipped)]
        self.assertEqual(paths, ["/A/B/F.TXT", "/A/E.TXT"])
        self.assertNotIn("unreachable folder", skipped)
        self.assertEqual(skipped.get("duplicate folder entry (its files listed once)"), 1)


if __name__ == "__main__":
    unittest.main()

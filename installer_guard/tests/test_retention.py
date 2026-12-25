"""Synthetic-only retention attack cases; no upstream or installer execution."""
import copy
import hashlib
import io
import json
import multiprocessing
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

try:
    from installer_guard.retention import Inventory, RetentionError, RetentionStore
except ImportError:
    Inventory = RetentionError = RetentionStore = None

BODY = b"synthetic wheel bytes\x00\xff"
INVENTORIES = Path(__file__).resolve().parents[2] / "inventories"
WHEEL_INVENTORY = INVENTORIES / "wheel-inventory.json"

def row():
    return dict(name="synthetic", version="1.0", filename="synthetic-1.0-py3-none-any.whl",
                url="https://files.pythonhosted.org/fixtures/synthetic-1.0-py3-none-any.whl",
                sha256=hashlib.sha256(BODY).hexdigest(), size_bytes=len(BODY), requires=[],
                hostname="files.pythonhosted.org", classification="pure-python",
                size_source="fixture", redirect="fixture", metadata_sha256="0"*64, yanked=False)

def writer(root, pipe, release):
    s = RetentionStore(root, Inventory.fixture([row()]))
    class Slow:
        first = True
        def read(self, amount):
            if self.first:
                self.first = False
                pipe.send("entered")
                release.wait(5)
                return BODY
            return b""
    try:
        s.retain(row(), Slow())
        pipe.send("ok")
    except RetentionError as e:
        pipe.send(e.code)

@unittest.skipUnless(os.name == "posix", "POSIX filesystem contract")
class RetentionTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(RetentionStore, "retention implementation missing")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = str(Path(self.temp.name) / "store")
        self.inventory = Inventory.fixture([row()])
        self.store = RetentionStore(self.root, self.inventory)
        self.addCleanup(self.store.close)

    def fails(self, code, fn):
        with self.assertRaises(RetentionError) as caught:
            fn()
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), code)

    def test_exact_approved_inventory_loads_all_43_including_distinct_torch_schema(self):
        inventory = Inventory.load_approved(WHEEL_INVENTORY)
        self.assertEqual(inventory.kind, "approved-43")
        self.assertEqual(inventory.source_sha, "85cbe8f9bfc192792c97bc6b4669c7b106b47212")
        self.assertEqual(inventory.profile, "t4-fp16")
        doc = json.loads(WHEEL_INVENTORY.read_bytes())
        self.assertEqual(len(doc["packages"]), 43)
        for package in doc["packages"]:
            self.assertEqual(inventory.bind(package), package["sha256"])
        self.assertEqual(sum(inventory.size(p["sha256"]) for p in doc["packages"]), 3626661706)
        pip = next(package for package in doc["packages"] if package["name"] == "pip")
        self.assertEqual(pip["version"], "26.3")
        self.assertEqual(pip["size_bytes"], 1950951)
        self.assertEqual(pip["sha256"], "f3b60b20ffaadd4415ed7957212a38ac63fa4c5fa375bd0f4a797777940fad13")
        changed = Path(self.temp.name)/"inventory.json"
        changed.write_bytes(WHEEL_INVENTORY.read_bytes()+b" ")
        self.fails("inventory_unapproved", lambda: Inventory.load_approved(changed))

    def test_historical_inventory_seal_is_inactive(self):
        previous = INVENTORIES / "wheel-inventory-20261127.json"
        self.assertTrue(previous.is_file())
        self.fails("inventory_unapproved", lambda: Inventory.load_approved(previous))

    def test_inventory_seal_rejects_changed_metadata_and_source(self):
        data = WHEEL_INVENTORY.read_bytes()
        doc = json.loads(data)
        pip = next(package for package in doc["packages"] if package["name"] == "pip")
        changed = Path(self.temp.name) / "inventory.json"
        for original, replacement in ((pip["metadata_sha256"], "a" * 64),
                                      (doc["source"], "a" * 40)):
            with self.subTest(field=original):
                modified = data.replace(original.encode("ascii"), replacement.encode("ascii"), 1)
                self.assertNotEqual(data, modified)
                changed.write_bytes(modified)
                self.fails("inventory_unapproved", lambda: Inventory.load_approved(changed))

    def test_approved_inventory_rejects_symbolic_links(self):
        leaf = Path(self.temp.name) / "inventory.json"
        leaf.symlink_to(WHEEL_INVENTORY)
        self.fails("inventory_unapproved", lambda: Inventory.load_approved(leaf))
        directory = Path(self.temp.name) / "inventory-directory"
        directory.symlink_to(WHEEL_INVENTORY.parent, target_is_directory=True)
        self.fails("inventory_unapproved", lambda: Inventory.load_approved(directory / WHEEL_INVENTORY.name))

    def test_approved_inventory_rejects_fifo_without_blocking(self):
        fifo = Path(self.temp.name) / "inventory-fifo"
        os.mkfifo(fifo)
        ctx = multiprocessing.get_context("fork")
        parent, child = ctx.Pipe(duplex=False)

        def load():
            parent.close()
            try:
                Inventory.load_approved(fifo)
            except RetentionError as error:
                child.send(error.code)

        process = ctx.Process(target=load)
        process.start()
        child.close()
        try:
            self.assertTrue(parent.poll(1), "inventory loader blocked on a FIFO")
            self.assertEqual(parent.recv(), "inventory_unapproved")
        finally:
            parent.close()
            if process.is_alive():
                process.kill()
            process.join(5)

    def test_fixture_identity_cannot_be_relabelled_as_approved(self):
        with self.assertRaises(AttributeError):
            self.inventory.kind = "approved-43"
        self.assertEqual(self.inventory.kind, "synthetic-fixture")
        self.assertIsNone(self.inventory.source_sha)
        self.assertIsNone(self.inventory.profile)

    def test_reopen_rejects_other_inventory_even_with_matching_pip_row(self):
        approved = Inventory.load_approved(WHEEL_INVENTORY)
        doc = json.loads(WHEEL_INVENTORY.read_bytes())
        pip = next(package for package in doc["packages"] if package["name"] == "pip")
        fixture = Inventory.fixture([pip])
        root = str(Path(self.temp.name) / "approved")
        with RetentionStore(root, approved) as store:
            self.assertEqual(store.state(pip), "planned")
        self.fails("ledger_corrupt", lambda: RetentionStore(root, fixture))

    def test_complete_stream_promotes_and_reopens_with_readback(self):
        result = self.store.retain(row(), io.BytesIO(BODY))
        self.assertEqual(Path(result).read_bytes(), BODY)
        self.assertEqual(os.stat(result).st_nlink, 1)
        self.assertEqual(os.stat(result).st_mode & 0o777, 0o600)
        self.assertEqual(self.store.state(row()), "retained-readback-verified")
        other = RetentionStore(self.root, self.inventory)
        self.addCleanup(other.close)
        self.assertEqual(other.state(row()), "retained-readback-verified")

    def test_exact_inventory_fields_bound(self):
        for field in row():
            changed = row()
            changed[field] = "wrong"
            self.fails("inventory_mismatch", lambda: self.store.retain(changed, io.BytesIO(BODY)))
        self.assertEqual(self.store.state(row()), "planned")

    def test_truncation_oversize_wrong_digest_fail_without_verified_body(self):
        for content, code in [(BODY[:-1], "size_mismatch"), (BODY+b"x", "size_mismatch"),
                              (b"x"*len(BODY), "digest_mismatch")]:
            with self.subTest(code=code), tempfile.TemporaryDirectory() as parent:
                with RetentionStore(str(Path(parent)/"s"), self.inventory) as store:
                    self.fails(code, lambda: store.retain(row(), io.BytesIO(content)))
                    self.assertEqual(store.state(row()), "failed")
                    self.assertEqual(list((Path(parent)/"s"/"objects").iterdir()), [])
                    self.fails("retry_forbidden", lambda: store.retain(row(), io.BytesIO(BODY)))

    def test_source_exception_is_bounded_and_failed(self):
        class Broken:
            def read(self, count):
                raise RuntimeError("SECRET credential /private/path")
        self.fails("source_failed", lambda: self.store.retain(row(), Broken()))
        self.assertNotIn("SECRET", (Path(self.root)/"ledger.json").read_text())
        self.assertEqual(self.store.state(row()), "failed")

    def test_duplicate_validates_existing_bytes_without_reading_source(self):
        result = self.store.retain(row(), io.BytesIO(BODY))
        self.assertEqual(self.store.retain(row(), None), result)
        Path(result).write_bytes(b"x"*len(BODY))
        self.fails("readback_mismatch", lambda: self.store.retain(row(), None))
        self.assertEqual(self.store.state(row()), "failed")

    def test_candidate_import_rejects_symlink_hardlink_and_path_traversal(self):
        source = Path(self.temp.name)/"candidate"
        source.write_bytes(BODY)
        source.chmod(0o600)
        link = Path(self.temp.name)/"link"
        link.symlink_to(source)
        self.fails("unsafe_path", lambda: self.store.import_file(row(), str(link)))
        link.unlink()
        os.link(source, link)
        self.fails("unsafe_file", lambda: self.store.import_file(row(), str(source)))
        link.unlink()
        self.fails("unsafe_path", lambda: self.store.import_file(row(), str(source.parent/"x"/".."/"candidate")))
        result = self.store.import_file(row(), str(source))
        self.assertEqual(Path(result).read_bytes(), BODY)

    def test_symlink_root_and_unsafe_directory_denied(self):
        link = Path(self.temp.name)/"linkroot"
        link.symlink_to(Path(self.root), target_is_directory=True)
        self.fails("unsafe_path", lambda: RetentionStore(str(link), self.inventory))
        Path(self.root).chmod(0o755)
        self.fails("unsafe_directory", lambda: RetentionStore(self.root, self.inventory))

    def test_corrupt_ledger_is_not_overwritten(self):
        path = Path(self.root)/"ledger.json"
        path.write_text('{"secret":"SENSITIVE"}')
        self.fails("ledger_corrupt", lambda: RetentionStore(self.root, self.inventory))
        self.assertEqual(path.read_text(), '{"secret":"SENSITIVE"}')

    def test_atomic_promotion_failure_is_failed_and_leaves_no_object(self):
        with mock.patch("installer_guard.retention.os.link", side_effect=OSError("SECRET")):
            self.fails("storage_failed", lambda: self.store.retain(row(), io.BytesIO(BODY)))
        self.assertEqual(self.store.state(row()), "failed")
        self.assertEqual(list((Path(self.root)/"objects").iterdir()), [])

    def test_atomic_ledger_failure_cannot_mark_success(self):
        with mock.patch("installer_guard.retention.os.replace", side_effect=OSError("SECRET")):
            self.fails("ledger_write_failed", lambda: self.store.retain(row(), io.BytesIO(BODY)))
        self.assertEqual(self.store.state(row()), "planned")
        self.assertEqual(list((Path(self.root)/"objects").iterdir()), [])

    def test_readback_mismatch_never_returns_success(self):
        original = self.store._readback
        calls = 0
        def tamper(digest):
            path = Path(self.root)/"objects"/digest
            path.write_bytes(b"x"*len(BODY))
            return original(digest)
        with mock.patch.object(self.store, "_readback", side_effect=tamper):
            self.fails("readback_mismatch", lambda: self.store.retain(row(), io.BytesIO(BODY)))
        self.assertEqual(self.store.state(row()), "failed")

    def test_hardlinked_verified_body_rejected(self):
        path = self.store.retain(row(), io.BytesIO(BODY))
        os.link(path, Path(self.temp.name)/"hardlink")
        self.fails("unsafe_file", lambda: self.store.state(row()))
        self.assertEqual(self.store.state(row()), "failed")

    def test_process_lock_prevents_concurrent_writer_race(self):
        ctx = multiprocessing.get_context("fork")
        parent, child = ctx.Pipe()
        release = ctx.Event()
        proc = ctx.Process(target=writer, args=(self.root, child, release))
        proc.start()
        try:
            self.assertTrue(parent.poll(5))
            self.assertEqual(parent.recv(), "entered")
            self.fails("store_busy", lambda: self.store.retain(row(), io.BytesIO(BODY)))
            release.set()
            self.assertTrue(parent.poll(5))
            self.assertEqual(parent.recv(), "ok")
        finally:
            release.set()
            proc.join(5)
            if proc.is_alive(): proc.kill(); proc.join()
        self.assertEqual(self.store.state(row()), "retained-readback-verified")

    def test_crashed_writer_requires_explicit_recovery_not_retry(self):
        ctx = multiprocessing.get_context("fork")
        parent, child = ctx.Pipe()
        release = ctx.Event()
        proc = ctx.Process(target=writer, args=(self.root, child, release))
        proc.start()
        self.assertTrue(parent.poll(5))
        self.assertEqual(parent.recv(), "entered")
        proc.kill(); proc.join(5)
        with RetentionStore(self.root, self.inventory) as reopened:
            self.assertEqual(reopened.state(row()), "failed")
            self.fails("retry_forbidden", lambda: reopened.retain(row(), io.BytesIO(BODY)))
        self.assertFalse((Path(self.root)/"objects"/row()["sha256"]).exists())

    def test_restart_after_promotion_interruption_keeps_failed_state(self):
        ctx = multiprocessing.get_context("fork")
        parent, child = ctx.Pipe()
        release = ctx.Event()

        def promote():
            link = os.link
            def pause_after_link(*args, **kwargs):
                link(*args, **kwargs)
                child.send("promoted")
                release.wait(5)

            with RetentionStore(self.root, self.inventory) as store:
                with mock.patch("installer_guard.retention.os.link", side_effect=pause_after_link):
                    store.retain(row(), io.BytesIO(BODY))

        process = ctx.Process(target=promote)
        process.start()
        try:
            self.assertTrue(parent.poll(5))
            self.assertEqual(parent.recv(), "promoted")
            self.fails("store_busy", lambda: self.store.state(row()))
        finally:
            process.kill()
            process.join(5)
            parent.close()
            child.close()

        with RetentionStore(self.root, self.inventory) as reopened:
            self.assertEqual(reopened.state(row()), "failed")
            self.fails("retry_forbidden", lambda: reopened.retain(row(), io.BytesIO(BODY)))
        with RetentionStore(self.root, self.inventory) as reopened_again:
            self.assertEqual(reopened_again.state(row()), "failed")

    def test_corrupted_verified_object_fails_after_restart(self):
        result = Path(self.store.retain(row(), io.BytesIO(BODY)))
        self.store.close()
        result.write_bytes(b"x" * len(BODY))
        with RetentionStore(self.root, self.inventory) as reopened:
            self.fails("readback_mismatch", lambda: reopened.state(row()))
        with RetentionStore(self.root, self.inventory) as reopened_again:
            self.assertEqual(reopened_again.state(row()), "failed")
            self.fails("retry_forbidden", lambda: reopened_again.retain(row(), io.BytesIO(BODY)))

    def test_cleanup_failure_never_leaks_exception_text(self):
        actual_unlink = os.unlink
        def fail_body_unlink(name, *args, **kwargs):
            if str(name).startswith(".body-"):
                raise OSError("SECRET cleanup /private/path")
            return actual_unlink(name, *args, **kwargs)
        with mock.patch("installer_guard.retention.os.unlink", side_effect=fail_body_unlink):
            self.fails("storage_failed", lambda: self.store.retain(row(), io.BytesIO(BODY)))
        self.assertEqual(self.store.state(row()), "failed")

    def test_installed_states_not_exposed(self):
        self.assertFalse(hasattr(self.store, "mark_installed"))
        self.assertFalse(hasattr(self.store, "mark_receipts_verified"))

if __name__ == "__main__": unittest.main()




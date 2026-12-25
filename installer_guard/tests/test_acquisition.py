"""Offline dual-transfer fixtures. No real wheel, installer, DNS or upstream traffic."""
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest

from installer_guard import relay
from installer_guard.retention import Inventory, RetentionStore
try:
    from installer_guard import acquisition, production_transport
except ImportError:
    acquisition = production_transport = None

BODY = b"small synthetic archive for offline fixtures"
def row():
    return dict(name="fixture", version="1", filename="fixture-1-py3-none-any.whl",
        url="https://files.pythonhosted.org/fixture/fixture-1-py3-none-any.whl",
        sha256=hashlib.sha256(BODY).hexdigest(), size_bytes=len(BODY), requires=[],
        hostname="files.pythonhosted.org", classification="pure-python",
        size_source="fixture", redirect="fixture", metadata_sha256="0"*64, yanked=False)

class AcquisitionTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(acquisition, "bounded acquisition implementation missing")
        self.assertTrue(hasattr(relay, "ParentTransfer"), "durable parent budget missing")
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.inventory=Inventory.fixture([row()])
        self.store=RetentionStore(str(self.root/"cas"),self.inventory);self.addCleanup(self.store.close)
        self.parent=relay.ParentTransfer.create(self.root/"run",relay.RunLimits("A",4096,4096,4,5,1024*1024,32*1024*1024),
            source_sha="a"*40,inventory_sha=self.inventory.fingerprint,ca_sha="b"*64)
        self.addCleanup(self.parent.close)
        self.parent.begin("acquisition")

    def acquire(self,response=None):
        transport=acquisition.FixtureTransport(response or acquisition.Response(
            200,row()["url"],[("Content-Length",str(len(BODY)))],io.BytesIO(BODY)))
        return acquisition.acquire_fixture(row(),self.store,self.parent,transport)

    def test_valid_complete_retention_is_not_installation(self):
        receipt=self.acquire()
        self.assertEqual(receipt.artifact_sha256,row()["sha256"])
        self.assertEqual(receipt.original_url,row()["url"])
        self.assertEqual(receipt.scope,"synthetic-fixture")
        self.assertFalse(receipt.installed_verified)
        self.assertEqual(receipt.source_sha,"a"*40)
        self.assertEqual(receipt.ca_sha,"b"*64)
        self.assertEqual(receipt.inventory_sha,self.inventory.fingerprint)
        self.assertEqual(self.parent.snapshot()["down"], len(BODY) + len(f"HTTP/1.1 200 OK\r\nContent-Length: {len(BODY)}\r\n\r\n"))
        self.assertEqual(self.store.state(row()),"retained-readback-verified")

    def test_reject_changed_url_identity_digest_and_complete_length(self):
        samples=[
            acquisition.Response(302,row()["url"],[("Content-Length",str(len(BODY)))],io.BytesIO(BODY)),
            acquisition.Response(200,"https://evil.example/x",[],io.BytesIO(BODY)),
            acquisition.Response(200,row()["url"],[("Content-Length","1")],io.BytesIO(BODY)),
            acquisition.Response(200,row()["url"],[("Content-Length",str(len(BODY))),("content-length",str(len(BODY)))],io.BytesIO(BODY)),
            acquisition.Response(200,row()["url"],[("Transfer-Encoding","chunked")],io.BytesIO(BODY)),
            acquisition.Response(200,row()["url"],[("Content-Encoding","gzip")],io.BytesIO(BODY))]
        # A failed run is terminal; every negative uses an independent workspace.
        for response in samples:
            with self.subTest(headers=response.headers),tempfile.TemporaryDirectory() as directory:
                inv=Inventory.fixture([row()])
                with RetentionStore(directory+"/store",inv) as store, relay.ParentTransfer.create(
                    Path(directory)/"run",relay.RunLimits("A",4096,4096,4,5,1024*1024,32*1024*1024),
                    source_sha="a"*40,inventory_sha=inv.fingerprint,ca_sha="b"*64) as parent:
                    parent.begin("acquisition")
                    with self.assertRaises(acquisition.AcquisitionError):
                        acquisition.acquire_fixture(row(),store,parent,acquisition.FixtureTransport(response))
                    self.assertEqual(parent.snapshot()["state"],"failed")

    def test_truncation_corrupt_body_and_oversize_never_retained(self):
        for data in (BODY[:-1],b"x"*len(BODY),BODY+b"extra"):
            with self.subTest(size=len(data)),tempfile.TemporaryDirectory() as directory:
                inv=Inventory.fixture([row()])
                with RetentionStore(directory+"/store",inv) as store, relay.ParentTransfer.create(
                    Path(directory)/"run",relay.RunLimits("A",4096,4096,4,5,1024*1024,32*1024*1024),
                    source_sha="a"*40,inventory_sha=inv.fingerprint,ca_sha="b"*64) as parent:
                    parent.begin("acquisition")
                    response=acquisition.Response(200,row()["url"],[("Content-Length",str(len(BODY)))],io.BytesIO(data))
                    with self.assertRaises(acquisition.AcquisitionError):
                        acquisition.acquire_fixture(row(),store,parent,acquisition.FixtureTransport(response))
                    self.assertNotEqual(store.state(row()),"retained-readback-verified")

    def test_row_substitution_rejected_before_open(self):
        changed=dict(row(),version="2")
        transport=acquisition.FixtureTransport(acquisition.Response(200,row()["url"],[],io.BytesIO(BODY)))
        with self.assertRaises(acquisition.AcquisitionError):
            acquisition.acquire_fixture(changed,self.store,self.parent,transport)
        self.assertEqual(transport.opens,0)

    def test_duplicate_reuses_cas_only_after_independent_readback(self):
        self.acquire()
        result=self.acquire()
        self.assertTrue(result.reused)
        self.assertEqual(self.parent.snapshot()["connections"],1)
        self.assertEqual(self.parent.snapshot()["down"], len(BODY) + len(f"HTTP/1.1 200 OK\r\nContent-Length: {len(BODY)}\r\n\r\n"))
        path=self.root/"cas"/"objects"/row()["sha256"]
        path.write_bytes(b"corrupted")
        with self.assertRaises(acquisition.AcquisitionError):
            self.acquire()

    def test_live_resolver_and_connector_are_disabled(self):
        self.assertIsNotNone(production_transport)
        for action in (production_transport.resolve,production_transport.connect,production_transport.open_response):
            with self.assertRaisesRegex(ValueError,"^E_LIVE_DISABLED$"):
                action("files.pythonhosted.org")

    def test_stream_error_is_sanitized_and_parent_failed(self):
        class Bad:
            def read(self,n):raise OSError("secret-token-password")
            def close(self):pass
        response=acquisition.Response(200,row()["url"],[],Bad())
        with self.assertRaises(acquisition.AcquisitionError) as caught:self.acquire(response)
        self.assertNotIn("secret",str(caught.exception))
        self.assertEqual(self.parent.snapshot()["state"],"failed")

    def make_parent(self, name, inventory, stage="A", **changed):
        bindings = dict(source_sha="a"*40, inventory_sha=inventory.fingerprint, ca_sha="b"*64)
        bindings.update(changed)
        parent = relay.ParentTransfer.create(
            self.root/name, relay.RunLimits(stage, 4096, 4096, 4, 5, 1024*1024, 32*1024*1024),
            **bindings)
        self.addCleanup(parent.close)
        parent.begin("acquisition")
        return parent

    def transport(self, item, body=BODY):
        return acquisition.FixtureTransport(acquisition.Response(
            200, item["url"], [], io.BytesIO(body)))

    def test_reuse_requires_durable_matching_ca_source_and_inventory(self):
        self.acquire()
        for key, value in (("ca_sha", "d"*64), ("source_sha", "e"*40)):
            parent = self.make_parent(key, self.inventory, **{key: value})
            transport = self.transport(row())
            with self.subTest(key=key), self.assertRaises(acquisition.AcquisitionError):
                acquisition.acquire_fixture(row(), self.store, parent, transport)
            self.assertEqual(transport.opens, 0)
            self.assertEqual(parent.snapshot()["state"], "failed")

    def test_import_with_valid_content_has_no_acquisition_provenance(self):
        path = self.root/"imported"
        path.write_bytes(BODY)
        path.chmod(0o600)
        self.store.import_file(row(), str(path))
        with self.assertRaises(acquisition.AcquisitionError):
            self.acquire()

    def test_reopened_store_reuses_matching_evidence_without_new_transfer(self):
        self.acquire()
        self.store.close()
        with RetentionStore(str(self.root/"cas"), self.inventory) as reopened:
            parent = self.make_parent("other", self.inventory, stage="B")
            transport = self.transport(row())
            receipt = acquisition.acquire_fixture(row(), reopened, parent, transport)
            self.assertTrue(receipt.reused)
            self.assertEqual(transport.opens, 0)
            self.assertFalse(receipt.installed_verified)

    def test_stage_both_passes_check_locked_authority_before_open(self):
        host = "download-r2.pytorch.org"
        item = dict(row(), hostname=host, url=row()["url"].replace("files.pythonhosted.org",host))
        inventory = Inventory.fixture([item])
        with RetentionStore(str(self.root/"othercas"), inventory) as store:
            for phase in ("acquisition", "installation"):
                parent = self.make_parent("host-"+phase, inventory)
                transport = self.transport(item)
                if phase == "installation":
                    parent.finish_pass()
                    parent.begin("installation")
                with self.subTest(phase=phase), self.assertRaises(acquisition.AcquisitionError):
                    if phase == "acquisition":
                        acquisition.acquire_fixture(item, store, parent, transport)
                    else:
                        acquisition.observe_install_transfer_fixture(item, parent, transport, inventory=inventory)
                self.assertEqual(transport.opens, 0)

    def test_reader_callbacks_never_invoked(self):
        invoked = []
        class Unreviewed:
            def read(self, size):
                invoked.append("read")
                return b""

            def close(self):
                invoked.append("close")

        with self.assertRaises(acquisition.AcquisitionError):
            self.acquire(acquisition.Response(200,row()["url"],[],Unreviewed()))
        self.assertEqual(invoked, [])

    def test_declared_fixture_size_limit_applies_before_open(self):
        item = dict(row(), size_bytes=1024*1024+1)
        inventory = Inventory.fixture([item])
        with RetentionStore(str(self.root/"sizecas"), inventory) as store:
            parent = self.make_parent("size", inventory)
            transport = self.transport(item)
            with self.assertRaises(acquisition.AcquisitionError):
                acquisition.acquire_fixture(item, store, parent, transport)
            self.assertEqual(parent.snapshot()["connections"], 0)

    def test_two_rows_have_independent_request_and_body_debits(self):
        second_body = b"second synthetic fixture body"
        second = dict(row(), name="second", size_bytes=len(second_body),
                      url=row()["url"].replace("/fixture/","/second/"),
                      sha256=hashlib.sha256(second_body).hexdigest())
        items = [row(), second]
        inventory = Inventory.fixture(items)
        with RetentionStore(str(self.root/"twocas"), inventory) as store:
            parent = self.make_parent("two", inventory)
            transport = acquisition.FixtureTransport(tuple(acquisition.Response(
                200, item["url"], [], io.BytesIO(body))
                for item, body in zip(items, [BODY, second_body])))
            for item in items:
                acquisition.acquire_fixture(item, store, parent, transport)
            self.assertEqual(parent.snapshot()["connections"], 2)
            self.assertGreater(parent.snapshot()["up"], 0)
            self.assertGreater(parent.snapshot()["down"], len(BODY)+len(second_body))


    def test_immutable_record_contains_exact_row_and_cannot_be_substituted(self):
        self.acquire()
        path = self.root/"cas"/("acquired-"+row()["sha256"]+".json")
        self.assertEqual(path.stat().st_mode & 0o777, 0o400)
        record = json.loads(path.read_bytes())
        self.assertEqual(record["row"], row())
        self.assertEqual(record["ca_sha"], "b"*64)
        self.assertEqual(record["source_sha"], "a"*40)
        self.assertEqual(record["inventory_sha"], self.inventory.fingerprint)
        moved = path.with_suffix(".backup")
        path.rename(moved)
        path.symlink_to(moved)
        with self.assertRaises(acquisition.AcquisitionError):
            self.acquire()

    def test_interrupted_record_commit_never_adopts_orphaned_cas_object(self):
        from unittest.mock import patch
        with patch.object(acquisition, "_publish_record", side_effect=OSError):
            with self.assertRaises(acquisition.AcquisitionError):
                self.acquire()
        self.assertEqual(self.store.state(row()), "retained-readback-verified")
        parent = self.make_parent("retry", self.inventory)
        with self.assertRaises(acquisition.AcquisitionError):
            acquisition.acquire_fixture(row(), self.store, parent, self.transport(row()))

    def test_concurrent_prior_import_cannot_issue_first_acquisition_record(self):
        from unittest.mock import patch
        retain = self.store.retain
        def competing_import(item, stream):
            retain(item, io.BytesIO(BODY))
            return retain(item, stream)
        with patch.object(self.store, "retain", side_effect=competing_import):
            with self.assertRaises(acquisition.AcquisitionError):
                self.acquire()
        self.assertEqual(list((self.root/"cas").glob("acquired-*.json")), [])

    def test_reuse_refuses_failed_parent_and_wrong_phase(self):
        self.acquire()
        self.parent.finish_pass()
        self.parent.begin("installation")
        with self.assertRaises(acquisition.AcquisitionError):
            self.acquire()
        with self.assertRaises(acquisition.AcquisitionError):
            self.acquire()

    def test_second_transfer_rejects_inconsistent_body_independently(self):
        self.acquire()
        self.parent.finish_pass()
        self.parent.begin("installation")
        with self.assertRaises(acquisition.AcquisitionError):
            acquisition.observe_install_transfer_fixture(
                row(), self.parent, self.transport(row(), b"x"*len(BODY)), inventory=self.inventory)
        self.assertEqual(self.store.state(row()), "retained-readback-verified")
        self.assertEqual(self.parent.snapshot()["state"], "failed")

    def test_optional_capture_returns_only_verified_second_transfer_bytes(self):
        from dataclasses import FrozenInstanceError
        self.parent.finish_pass()
        self.parent.begin("installation")
        self.assertEqual(self.store.state(row()), "planned")
        first = acquisition.observe_install_transfer_fixture(
            row(), self.parent, self.transport(row()), inventory=self.inventory)
        self.assertEqual(first, row()["sha256"])
        observed = acquisition.observe_install_transfer_fixture(
            row(), self.parent, self.transport(row()), inventory=self.inventory, capture_body=True)
        self.assertEqual(observed.body, BODY)
        self.assertIs(type(observed.body), bytes)
        self.assertEqual(observed.digest, hashlib.sha256(observed.body).hexdigest())
        self.assertEqual(observed.original_url, row()["url"])
        with self.assertRaises(FrozenInstanceError):
            observed.body = b"new"
        self.assertEqual(self.store.state(row()), "planned")
        with self.assertRaises(acquisition.AcquisitionError):
            acquisition.observe_install_transfer_fixture(
                row(), self.parent, self.transport(row(), b"x"*len(BODY)),
                inventory=self.inventory, capture_body=True)

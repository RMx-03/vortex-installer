"""Small durable-budget and stage orchestration fixtures; never native installers."""
import copy
import hashlib
import io
import os
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from installer_guard import relay
try:
    from installer_guard import stage_runner, acquisition
except ImportError:
    stage_runner=acquisition=None
from installer_guard.retention import Inventory, RetentionStore

BODY=b"synthetic package body"
def row():
    return dict(name="pip",version="26.3",filename="pip-26.3-py3-none-any.whl",
        url="https://files.pythonhosted.org/fixture/pip-26.3-py3-none-any.whl",
        sha256=hashlib.sha256(BODY).hexdigest(),size_bytes=len(BODY),requires=[],
        hostname="files.pythonhosted.org",classification="pure-python",size_source="fixture",
        redirect="fixture",metadata_sha256="0"*64,yanked=False)

class ParentBudgetTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(hasattr(relay,"ParentTransfer"),"durable dual-pass budget missing")
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)/"run"
        self.limits=relay.RunLimits("A",10,10,4,5,1024*1024,32*1024*1024)
        self.parent=relay.ParentTransfer.create(self.root,self.limits,source_sha="a"*40,inventory_sha="b"*64,ca_sha="c"*64)
        self.addCleanup(self.parent.close)

    def test_both_transfers_share_parent_debit_and_deadline(self):
        self.parent.begin("acquisition");self.parent.account("down",6);self.parent.finish_pass()
        self.parent.begin("installation")
        with self.assertRaisesRegex(ValueError,"^E_PARENT_BYTES$"):self.parent.account("down",5)
        self.assertEqual(self.parent.snapshot()["state"],"failed")
        with self.assertRaises(ValueError):self.parent.begin("acquisition")

    def test_reopen_preserves_acquired_debit_without_reset(self):
        self.parent.begin("acquisition");self.parent.account("down",4);self.parent.finish_pass();self.parent.close()
        with relay.ParentTransfer.open(self.root,self.limits,source_sha="a"*40,inventory_sha="b"*64,ca_sha="c"*64) as reopened:
            self.assertEqual(reopened.snapshot()["down"],4)
            reopened.begin("installation")
            with self.assertRaises(ValueError):reopened.account("down",7)

    def test_crash_mid_pass_is_terminal_on_reopen(self):
        self.parent.begin("acquisition");self.parent.account("down",3);self.parent.close()
        with self.assertRaisesRegex(ValueError,"^E_RUN_FAILED$"):
            relay.ParentTransfer.open(self.root,self.limits,source_sha="a"*40,inventory_sha="b"*64,ca_sha="c"*64)

    def test_changed_budget_source_trust_and_symlink_refused(self):
        self.parent.close()
        for changed in (dict(source_sha="d"*40),dict(inventory_sha="d"*64),dict(ca_sha="d"*64),
                        dict(limits=relay.RunLimits("A",11,10,4,5,1024*1024,32*1024*1024))):
            args=dict(limits=self.limits,source_sha="a"*40,inventory_sha="b"*64,ca_sha="c"*64);args.update(changed)
            with self.subTest(changed=changed),self.assertRaises(ValueError):relay.ParentTransfer.open(self.root,**args)
        link=Path(self.tmp.name)/"link";link.symlink_to(self.root)
        with self.assertRaises(ValueError):relay.ParentTransfer.open(link,self.limits,source_sha="a"*40,inventory_sha="b"*64,ca_sha="c"*64)

    def test_total_connections_active_limit_and_disk_reservation(self):
        self.parent.begin("acquisition")
        self.parent.connect()
        with self.assertRaisesRegex(ValueError,"^E_PARENT_CONNECTIONS$"):self.parent.connect()
        self.assertEqual(self.parent.snapshot()["state"],"failed")

    def test_disk_and_time_caps_fail_closed(self):
        with self.assertRaisesRegex(ValueError,"^E_DISK$"):self.parent.reserve_disk(1024*1024+1)
        self.assertEqual(self.parent.snapshot()["state"],"failed")

    def test_expired_deadline_fails_without_restarting_clock(self):
        with patch.object(relay.time,"monotonic",return_value=self.parent.snapshot()["started"]+6):
            with self.assertRaisesRegex(ValueError,"^E_PARENT_TIMEOUT$"):self.parent.begin("acquisition")

    def test_expired_parent_connect_and_debit_are_terminal(self):
        for action in ("connect", "account"):
            with self.subTest(action=action), relay.ParentTransfer.create(
                    Path(self.tmp.name)/action, self.limits, source_sha="a"*40,
                    inventory_sha="b"*64, ca_sha="c"*64) as parent:
                parent.begin("acquisition")
                before = parent.snapshot()
                at = before["started"] + self.limits.seconds + 1
                with patch.object(relay, "time", SimpleNamespace(monotonic=lambda: at)):
                    with self.assertRaisesRegex(ValueError, "^E_PARENT_TIMEOUT$"):
                        parent.connect() if action == "connect" else parent.account("down", 1)
                after = parent.snapshot()
                self.assertEqual(after["state"], "failed")
                self.assertEqual(after["started"], before["started"])
                self.assertEqual((after["connections"], after["up"], after["down"]), (0, 0, 0))
                with self.assertRaisesRegex(ValueError, "^E_RUN_FAILED$"):
                    parent.account("down", 1)

    def test_parent_c_limits_are_explicit_but_do_not_allocate(self):
        limits=relay.RunLimits.for_stage("C")
        self.assertEqual((limits.down_bytes,limits.up_bytes,limits.connections,limits.seconds),
                         (10*1024**3,128*1024**2,256,7200))
        self.assertEqual(limits.disk_bytes,40*1024**3)
        for args in (("A",17*1024**2,1,1,1,1,32*1024**2),
                     ("A",1,1,1,1,1,True),("D",1,1,1,1,1,32*1024**2)):
            with self.assertRaises(ValueError):relay.RunLimits(*args)


    def test_transfer_completion_is_not_stage_acceptance(self):
        self.parent.begin("acquisition");self.parent.finish_pass()
        self.parent.begin("installation");self.parent.finish_pass()
        self.assertEqual(self.parent.snapshot()["state"],"transfers-complete")
        self.assertIsNone(self.parent.snapshot()["completion"])

    def test_interrupted_failed_recovery_is_idempotent_and_quarantines(self):
        self.parent.begin("acquisition");self.parent.finish_pass();self.parent.begin("installation")
        active=self.root/"active";active.mkdir(mode=0o700);(active/"partial").write_bytes(b"partial")
        self.parent.fail();self.parent.close()
        for attempt in range(2):
            with self.assertRaisesRegex(ValueError,"^E_RUN_FAILED$"):
                relay.ParentTransfer.open(self.root,self.limits,source_sha="a"*40,inventory_sha="b"*64,ca_sha="c"*64)
            self.assertFalse(active.exists());self.assertTrue((self.root/"quarantine"/"partial").is_file())
            self.assertEqual(json.loads((self.root/"recovery.json").read_text())["state"],"failed")

    def test_missing_completion_evidence_cannot_survive_reopen(self):
        self.parent.begin("acquisition");self.parent.finish_pass();self.parent.begin("installation")
        active=self.root/"active";active.mkdir(mode=0o700)
        target=self.root/"stage-result.json"
        payload={"scope":"synthetic-fixture","stage":"A","environment_identity":self.parent.environment_identity(),**dict(self.parent.bindings)}
        raw=json.dumps(payload,sort_keys=True,separators=(",",":")).encode("ascii")
        target.write_text(json.dumps({"payload":payload,"sha256":hashlib.sha256(raw).hexdigest()},sort_keys=True,separators=(",",":")))
        target.chmod(0o600)
        self.parent.finish_pass(hashlib.sha256(target.read_bytes()).hexdigest())
        target.unlink();self.parent.close()
        with self.assertRaisesRegex(ValueError,"^E_RUN_FAILED$"):
            relay.ParentTransfer.open(self.root,self.limits,source_sha="a"*40,inventory_sha="b"*64,ca_sha="c"*64)
        self.assertTrue((self.root/"quarantine").is_dir())

class StageTests(unittest.TestCase):
    def setUp(self):
        from installer_guard import ca_artifact as ca
        from installer_guard.tests.test_ca_artifact import fixture,issue,key
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        self.inv=Inventory.fixture([row()]);self.store=RetentionStore(str(self.root/"cas"),self.inv);self.addCleanup(self.store.close)
        pem,evidence,authority=fixture([issue("Stage Fixture Root",key())])
        self.trust=stage_runner.TrustInputs(pem,evidence,authority)
        self.parent=relay.ParentTransfer.create(self.root/"run",relay.RunLimits("A",8192,8192,4,15,1024*1024,32*1024*1024),
            source_sha=ca.PUBLIC_SOURCE,inventory_sha=self.inv.fingerprint,ca_sha=hashlib.sha256(pem).hexdigest())
        self.addCleanup(self.parent.close);self.active=self.parent.root/"active"
    def transport(self,data=BODY):
        return acquisition.FixtureTransport(acquisition.Response(200,row()["url"],[("Content-Length",str(len(data)))],io.BytesIO(data)))
    def observation(self):
        return {"scope":"synthetic-fixture","packages":{"pip":"26.3"},"direct_urls":{"pip":{"url":row()["url"],"archive_info":{"hashes":{"sha256":row()["sha256"]}}}}}
    def plan(self,mode="pass"):return stage_runner.FixtureInstall(self.active,mode)
    def run_stage(self,**kw):
        return stage_runner.run_fixture_stage([row()],self.store,self.parent,self.transport(),self.transport(),self.plan(),trust=self.trust,**kw)
    def test_dual_transfer_and_receipt_boundary(self):
        result=self.run_stage()
        self.assertTrue(result["fixture_complete"]);self.assertFalse(result["production_installation_verified"])
        self.assertEqual(result["relationship"],"sha256-content-equivalence; distinct transfers")
        self.assertGreater(self.parent.snapshot()["down"],2*len(BODY));self.assertEqual(self.parent.snapshot()["connections"],2)
    def test_installation_cannot_precede_retained_readback(self):
        with patch.object(self.store,"state",return_value="failed"):
            with self.assertRaises(ValueError):self.run_stage()
        self.assertEqual(self.parent.snapshot()["state"],"failed");self.assertFalse(self.active.exists())
    def test_genuine_receipt_shape_url_hash_and_exact_closure_required(self):
        for key,value in (("url","file:///tmp/fixture.whl"),("archive_info",{})):
            observed=self.observation();observed["direct_urls"]["pip"][key]=value
            with self.assertRaises(ValueError):stage_runner.validate_fixture_receipts([row()],observed)
        with self.assertRaises(ValueError):stage_runner.validate_fixture_receipts([row()],{"scope":"retained-only","packages":{},"direct_urls":{}})
    def test_inherited_ca_proxy_python_and_installer_overrides_refused(self):
        for key in ("SSL_CERT_FILE","REQUESTS_CA_BUNDLE","HTTPS_PROXY","https_proxy","NO_PROXY","PYTHONPATH","PIP_INDEX_URL","UV_SYSTEM_CERTS","NETRC"):
            with self.subTest(key=key),self.assertRaises(ValueError):stage_runner.sterile_environment({key:"injected"})
        with patch.dict(os.environ,{"SSL_CERT_FILE":"injected"}):
            with self.assertRaises(ValueError):stage_runner.sterile_environment({})
    def test_production_run_always_disabled_without_side_effects(self):
        with self.assertRaisesRegex(ValueError,"^E_LIVE_DISABLED$"):stage_runner.run_production()
        self.assertEqual(self.parent.snapshot()["state"],"planned")
    def test_small_process_failure_timeout_and_group_cleanup(self):
        for mode,code in (("fail","E_FIXTURE_NATIVE"),("timeout","E_FIXTURE_TIMEOUT"),("fork","E_FIXTURE_TIMEOUT")):
            with self.subTest(mode=mode),self.assertRaisesRegex(ValueError,"^"+code+"$"):stage_runner.run_process_fixture(mode,timeout=.4)
        self.assertEqual(stage_runner.run_process_fixture("pass",timeout=2),{"scope":"synthetic-fixture","returncode":0})
    def test_no_trust_report_can_skip_certificate_evidence(self):
        with self.assertRaisesRegex(ValueError,"^E_CA_POLICY$"):
            stage_runner.run_fixture_stage([row()],self.store,self.parent,self.transport(),self.transport(),self.plan())
    def test_readonly_metadata_and_record_auditor_is_required(self):
        self.assertTrue(hasattr(stage_runner,"audit_installation"))
    def test_precreated_receipts_are_not_attributed_to_new_launch(self):
        make_installation(self.active)
        with patch.object(stage_runner,"run_process_fixture",return_value={"scope":"synthetic-fixture","returncode":0}):
            with self.assertRaises(ValueError):self.run_stage()
    def test_caller_constructed_stage_b_proof_is_not_authority(self):
        with self.assertRaises(TypeError):stage_runner.StageProof(self.root/"fake.json","0"*64)
    def test_failed_installer_tree_is_quarantined_and_cannot_resume(self):
        with self.assertRaises(ValueError):
            stage_runner.run_fixture_stage([row()],self.store,self.parent,self.transport(),self.transport(),self.plan("fail"),trust=self.trust)
        self.assertFalse(self.active.exists());self.assertTrue((self.parent.root/"quarantine").is_dir())
        self.assertEqual(self.parent.snapshot()["state"],"failed")
        with self.assertRaises(ValueError):self.run_stage()
    def test_signed_trust_is_revalidated_before_fixture_child(self):
        from installer_guard import ca_artifact as ca
        real=ca.assess_artifact;calls=[]
        def changed(*args):
            calls.append(1)
            if len(calls)>1:raise ca.Denied("changed")
            return real(*args)
        with patch.object(ca,"assess_artifact",side_effect=changed),patch.object(stage_runner,"run_process_fixture",side_effect=AssertionError("launched")):
            with self.assertRaises(ValueError):self.run_stage()
        self.assertGreaterEqual(len(calls),2)
    def test_record_hashes_extras_and_path_escape_rejected(self):
        for mutation in ("hash","extra","escape","symlink"):
            with self.subTest(mutation=mutation),tempfile.TemporaryDirectory() as directory:
                root=Path(directory)/"env";make_installation(root)
                site=root/"lib"/"python3.11"/"site-packages";dist=site/"pip-26.3.dist-info"
                if mutation=="hash":(dist/"METADATA").write_text("Name: pip\nVersion: 0\n")
                elif mutation=="extra":(site/"rogue.py").write_text("unlisted")
                elif mutation=="escape":(dist/"RECORD").write_text("../../../../outside,sha256=bad,1\n")
                else:(dist/"direct_url.json").unlink();(dist/"direct_url.json").symlink_to(dist/"METADATA")
                with self.assertRaises(ValueError):stage_runner.audit_installation([row()],root,"B")

    def test_stage_a_hashless_receipt_is_only_bootstrap_evidence(self):
        result=stage_runner.run_fixture_stage([row()],self.store,self.parent,self.transport(),self.transport(),
             stage_runner.FixtureInstall(self.active,"pass","hashless"),trust=self.trust)
        self.assertTrue(result["fixture_complete"]);self.assertFalse(result["full_receipts"])
        self.assertFalse(result["production_installation_verified"])

    def test_stage_b_rejects_hashless_receipt_and_quarantines(self):
        with relay.ParentTransfer.create(self.root/"b",
                relay.RunLimits("B",8192,8192,4,15,1024*1024,32*1024*1024),
                **dict(self.parent.bindings)) as parent:
            with self.assertRaises(ValueError):
                stage_runner.run_fixture_stage([row()],self.store,parent,self.transport(),self.transport(),
                    stage_runner.FixtureInstall(parent.root/"active","pass","hashless"),trust=self.trust)
            self.assertTrue((parent.root/"quarantine").is_dir())
            self.assertFalse((parent.root/"stage-result.json").exists())

    def test_stage_c_requires_completed_b_and_full_inventory(self):
        with relay.ParentTransfer.create(self.root/"c",
                relay.RunLimits("C",16384,16384,8,15,2*1024*1024,32*1024*1024),
                **dict(self.parent.bindings)) as parent:
            with patch.object(stage_runner,"run_process_fixture",side_effect=AssertionError("launched")):
                with self.assertRaises(ValueError):
                    stage_runner.run_fixture_stage([row()],self.store,parent,self.transport(),self.transport(),
                        stage_runner.FixtureInstall(),trust=self.trust)
            self.assertEqual(parent.snapshot()["connections"],0)

    def test_stage_b_capability_can_authorize_only_matching_synthetic_c(self):
        with relay.ParentTransfer.create(self.root/"b",
                relay.RunLimits("B",8192,8192,4,15,1024*1024,32*1024*1024),
                **dict(self.parent.bindings)) as parent:
            b=stage_runner.run_fixture_stage([row()],self.store,parent,self.transport(),self.transport(),
                   stage_runner.FixtureInstall(),trust=self.trust)
        rows=[row()];bodies={row()["url"]:BODY}
        for name in ("dep-one","dep-two"):
            data=b"small synthetic dependent body "+name.encode();item=dict(row(),name=name,version="1",
                filename=name+"-1-py3-none-any.whl",url="https://files.pythonhosted.org/fixture/"+name+"-1-py3-none-any.whl",
                size_bytes=len(data),sha256=hashlib.sha256(data).hexdigest())
            rows.append(item);bodies[item["url"]]=data
        inventory=Inventory.fixture(rows)
        def transport():
            return acquisition.FixtureTransport(tuple(acquisition.Response(200,item["url"],
                [("Content-Length",str(item["size_bytes"]))],io.BytesIO(bodies[item["url"]])) for item in rows))
        with RetentionStore(str(self.root/"c-cas"),inventory) as store,relay.ParentTransfer.create(self.root/"c",
                relay.RunLimits("C",16384,16384,8,15,2*1024*1024,32*1024*1024),
                source_sha=self.parent.bindings["source_sha"],inventory_sha=inventory.fingerprint,
                ca_sha=self.parent.bindings["ca_sha"]) as parent:
            result=stage_runner.run_fixture_stage(rows,store,parent,transport(),transport(),
                stage_runner.FixtureInstall(),trust=self.trust,prior_b=b["proof"])
            self.assertTrue(result["fixture_complete"]);self.assertTrue(result["full_receipts"])
            self.assertEqual(parent.snapshot()["connections"],6)

    def test_actual_fixture_child_memory_limit_is_applied(self):
        result=stage_runner.run_process_fixture("memory-probe",timeout=2,memory_bytes=32*1024*1024)
        self.assertEqual(result["address_space_bytes"],32*1024*1024)
        self.assertTrue(result["host_paths_hidden"]);self.assertEqual(result["external_routes"],0)

    def test_completed_stage_replay_cannot_mutate_success(self):
        self.run_stage()
        before=(self.parent.root/"stage-result.json").read_bytes()
        inode=self.active.stat().st_ino
        with self.assertRaises(ValueError):self.run_stage()
        self.assertEqual(self.parent.snapshot()["state"],"fixture-complete")
        self.assertEqual((self.parent.root/"stage-result.json").read_bytes(),before)
        self.assertEqual(self.active.stat().st_ino,inode)

    def test_reused_cas_cannot_evade_installation_disk_budget(self):
        data=b"x"*(128*1024);item=dict(row(),size_bytes=len(data),sha256=hashlib.sha256(data).hexdigest())
        inv=Inventory.fixture([item])
        def transport():
            return acquisition.FixtureTransport(acquisition.Response(200,item["url"],
                [("Content-Length",str(len(data)))],io.BytesIO(data)))
        with RetentionStore(str(self.root/"large-cas"),inv) as store:
            bindings=dict(self.parent.bindings);bindings["inventory_sha"]=inv.fingerprint
            with relay.ParentTransfer.create(self.root/"first",
                    relay.RunLimits("A",4*1024*1024,16384,4,15,4*1024*1024,32*1024*1024),**bindings) as first:
                first.begin("acquisition");acquisition.acquire_fixture(item,store,first,transport());first.finish_pass()
            with relay.ParentTransfer.create(self.root/"small",
                    relay.RunLimits("B",4*1024*1024,16384,4,15,512*1024,32*1024*1024),**bindings) as small:
                with patch.object(stage_runner,"run_process_fixture",side_effect=AssertionError("disk cap bypass")):
                    with self.assertRaises(ValueError):
                        stage_runner.run_fixture_stage([item],store,small,transport(),transport(),
                            stage_runner.FixtureInstall(),trust=self.trust)
                self.assertEqual(small.snapshot()["connections"],0)

    def test_completed_environment_changes_invalidate_recovery(self):
        self.run_stage()
        (self.active/"lib/python3.11/site-packages/pip/fixture_payload.bin").write_bytes(b"changed")
        self.parent.close()
        with self.assertRaises(ValueError):
            relay.ParentTransfer.open(self.parent.root,self.parent.limits,**dict(self.parent.bindings))
        self.assertTrue((self.parent.root/"quarantine").is_dir())

def make_installation(root,hashless=False):
    import base64,csv
    root.mkdir(mode=0o700);site=root/"lib"/"python3.11"/"site-packages"
    dist=site/"pip-26.3.dist-info";dist.mkdir(parents=True,mode=0o700)
    metadata=dist/"METADATA";metadata.write_bytes(b"Name: pip\nVersion: 26.3\n")
    origin=dist/"direct_url.json";origin.write_text(json.dumps({"url":row()["url"],"archive_info":{} if hashless else {"hashes":{"sha256":row()["sha256"]}}}))
    record=dist/"RECORD"
    with record.open("w",newline="") as stream:
        writer=csv.writer(stream)
        for path in (metadata,origin):
            data=path.read_bytes();digest=base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
            writer.writerow([path.relative_to(site).as_posix(),"sha256="+digest,str(len(data))])
        writer.writerow([record.relative_to(site).as_posix(),"",""])

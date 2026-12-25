"""Linux namespace fixture tests. These never resolve or contact an upstream host."""
import pathlib
import shutil
import tempfile
import unittest

from sandbox import fixture_command, validate_run_root, safe_environment

class SandboxTests(unittest.TestCase):
    def test_command_separates_all_namespaces_and_no_host_routes(self):
        with tempfile.TemporaryDirectory(prefix="vortex-guard-") as tmp:
            root=pathlib.Path(tmp)
            root.chmod(0o700)
            code=pathlib.Path(__file__).resolve().parents[1]
            (root/"relay").mkdir(mode=0o700)
            (root/"fixture.crt").write_text("fixture-only")
            command=fixture_command(root,code)
            for flag in ("--unshare-net","--unshare-user","--unshare-pid","--clearenv","--cap-drop","--die-with-parent"):
                self.assertIn(flag,command)
            self.assertNotIn("--share-net",command)
            self.assertNotIn("/mnt",command)
    def test_environment_does_not_inherit_credentials(self):
        self.assertEqual(safe_environment()["PATH"],"/empty")
        self.assertFalse(any(key.startswith(("UV_","PIP_","VORTEX_GPU_")) for key in safe_environment()))
    def test_symlink_or_public_run_root_rejected(self):
        with tempfile.TemporaryDirectory(prefix="vortex-guard-") as tmp:
            root=pathlib.Path(tmp)
            root.chmod(0o700)
            alias=root/"alias"
            alias.symlink_to(root)
            with self.assertRaises(ValueError):
                validate_run_root(alias)
            with self.assertRaisesRegex(ValueError,"^UNSAFE_RUN_ROOT$"):
                validate_run_root(pathlib.Path("/usr"))
        with tempfile.TemporaryDirectory(prefix="vortex-other-") as tmp:
            root=pathlib.Path(tmp)
            root.chmod(0o700)
            with self.assertRaisesRegex(ValueError,"^UNSAFE_RUN_ROOT$"):
                validate_run_root(root)

    def test_timeout_kills_and_reaps_entire_fixture_group(self):
        import subprocess
        from unittest import mock
        import sandbox
        with tempfile.TemporaryDirectory(prefix="vortex-guard-") as tmp:
            root=pathlib.Path(tmp)
            values={"/proc/self/cgroup":"0::/vortex-guard-fixture.scope\n",
                    "memory.max":"268435456","memory.swap.max":"0","pids.max":"32","cpu.max":"100000 100000"}
            def read(p,*args,**kwargs):
                return values.get(str(p),values.get(p.name,""))
            process=mock.Mock(pid=123,returncode=-9)
            process.wait.side_effect=[subprocess.TimeoutExpired(["fixture"],15),None]
            with mock.patch("sandbox.fixture_command",return_value=["fixture"]),\
                 mock.patch.object(pathlib.Path,"read_text",read),\
                 mock.patch("sandbox.subprocess.Popen",return_value=process),\
                 mock.patch("sandbox.os.killpg") as kill:
                with self.assertRaisesRegex(ValueError,"E_FIXTURE_TIMEOUT"):
                    sandbox.run_fixture(root,root,["1234"])
                kill.assert_called_once_with(123,9)
                self.assertEqual(process.wait.call_count,2)
    def test_unapproved_fixture_arguments_rejected(self):
        import sandbox
        from unittest import mock
        with mock.patch("sandbox.fixture_command",return_value=["fixture"]):
            for args in ([],["/bin/sh"],["1","2"],["0"],["65536"]):
                with self.subTest(args=args),self.assertRaisesRegex(ValueError,"UNSAFE_FIXTURE_ARGUMENT"):
                    sandbox.run_fixture(pathlib.Path("/unused"),pathlib.Path("/unused"),args)

    def test_missing_root_and_io_failures_do_not_disclose_paths(self):
        from unittest import mock
        import sandbox
        secret="/tmp/vortex-guard-SECRET-missing"
        for function,args in ((sandbox.validate_run_root,[pathlib.Path(secret)]),
                              (sandbox.fixture_command,[pathlib.Path(secret),pathlib.Path(secret)])):
            with self.assertRaises(ValueError) as caught:
                function(*args)
            self.assertEqual(str(caught.exception),"E_FIXTURE_IO")
            self.assertNotIn("SECRET",str(caught.exception))
        with mock.patch("sandbox.fixture_command",side_effect=OSError("SECRET private credential")):
            with self.assertRaisesRegex(ValueError,"E_FIXTURE_IO"):
                sandbox.run_fixture(pathlib.Path(secret),pathlib.Path(secret),["1234"])

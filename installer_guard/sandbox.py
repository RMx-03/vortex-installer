"""Bounded fixture-only Linux namespace runner. No installer or live-network entry point."""
from pathlib import Path
import json
import os
import signal
import stat
import subprocess

LIBROOT=Path("/usr/lib/x86_64-linux-gnu")
LIBRARIES=("libc.so.6","libm.so.6","libgcc_s.so.1","librt.so.1","libpthread.so.0",
           "libdl.so.2","libutil.so.1","libexpat.so.1","libz.so.1","libssl.so.3",
           "libcrypto.so.3","libzstd.so.1")


_FAILURE_CODES={"UNSAFE_RUN_ROOT","UNSAFE_FIXTURE_CODE","UNSAFE_RELAY_DIRECTORY",
                "UNTRUSTED_HOST_LIBRARY","UNTRUSTED_LOADER","MISSING_FIXTURE_CA",
                "UNSAFE_FIXTURE_ARGUMENT","MISSING_BOUNDED_SCOPE","SCOPE_LIMIT_MISMATCH",
                "E_FIXTURE_TIMEOUT","E_FIXTURE_IO"}

def bounded_errors(function):
    """Public denial APIs expose only a fixed vocabulary, suppressing OS paths."""
    def bounded(*args,**kwargs):
        try:
            return function(*args,**kwargs)
        except Exception as error:
            code=str(error) if isinstance(error,ValueError) and str(error) in _FAILURE_CODES else "E_FIXTURE_IO"
            raise ValueError(code) from None
    return bounded

@bounded_errors
def validate_run_root(root):
    root=Path(root)
    info=root.lstat()
    if (not root.is_absolute() or root.resolve()!=root or not stat.S_ISDIR(info.st_mode)
            or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o700
            or not str(root).startswith("/tmp/vortex-guard-")):
        raise ValueError("UNSAFE_RUN_ROOT")
    return root

def safe_environment():
    return {"PATH":"/empty","HOME":"/work/home","LANG":"C","LC_ALL":"C",
            "TMPDIR":"/work","PYTHONHASHSEED":"0"}

@bounded_errors
def fixture_command(root,code):
    root=validate_run_root(root)
    code=Path(code)
    if code.resolve()!=code or not code.is_dir() or not (code/"fixture_worker.py").is_file():
        raise ValueError("UNSAFE_FIXTURE_CODE")
    relay=root/"relay"
    if relay.resolve()!=relay or not relay.is_dir() or stat.S_IMODE(relay.stat().st_mode)!=0o700:
        raise ValueError("UNSAFE_RELAY_DIRECTORY")
    args=["/usr/bin/bwrap","--unshare-user","--unshare-net","--unshare-pid","--unshare-ipc",
          "--unshare-uts","--unshare-cgroup","--disable-userns","--assert-userns-disabled",
          "--uid",str(os.getuid()),"--gid",str(os.getgid()),"--cap-drop","ALL",
          "--clearenv","--die-with-parent","--new-session",
          "--size","8388608","--tmpfs","/","--dir","/usr/lib/x86_64-linux-gnu","--dir","/lib64",
          "--symlink","usr/lib","/lib","--dir","/dev","--dev-bind","/dev/null","/dev/null",
          "--proc","/proc","--remount-ro","/proc",
          "--size","33554432","--tmpfs","/work",
          "--ro-bind",str(code),"/control","--ro-bind",str(relay),"/relay",
          "--ro-bind","/usr/bin/python3.14","/usr/bin/python3.14",
          "--ro-bind","/usr/lib/python3.14","/usr/lib/python3.14"]
    for name in LIBRARIES:
        path=(LIBROOT/name).resolve(strict=True)
        info=path.stat()
        if not path.is_file() or info.st_uid!=0 or info.st_mode&0o022:
            raise ValueError("UNTRUSTED_HOST_LIBRARY")
        args+=["--ro-bind",str(path),str(LIBROOT/name)]
    loader=(LIBROOT/"ld-linux-x86-64.so.2").resolve(strict=True)
    if loader.stat().st_uid!=0 or loader.stat().st_mode&0o022:
        raise ValueError("UNTRUSTED_LOADER")
    args+=["--ro-bind",str(loader),"/lib64/ld-linux-x86-64.so.2"]
    ca=root/"fixture.crt"
    if ca.is_symlink() or not ca.is_file():
        raise ValueError("MISSING_FIXTURE_CA")
    args+=["--ro-bind",str(ca),"/fixture.crt","--remount-ro","/","--chdir","/work"]
    for key,value in safe_environment().items():
        args+=["--setenv",key,value]
    return args

@bounded_errors
def run_fixture(root,code,arguments):
    """Caller supplies only fixture_worker arguments, never arbitrary child commands."""
    command=fixture_command(root,code)
    if (type(arguments) is not list or len(arguments)!=1 or type(arguments[0]) is not str
            or not arguments[0].isdigit() or not 1<=int(arguments[0])<=65535):
        raise ValueError("UNSAFE_FIXTURE_ARGUMENT")
    cgroup=Path("/proc/self/cgroup").read_text().strip().split("::",1)[-1]
    if not Path(cgroup).name.startswith("vortex-guard-"):
        raise ValueError("MISSING_BOUNDED_SCOPE")
    limits={"memory.max":"268435456","memory.swap.max":"0","pids.max":"32","cpu.max":"100000 100000"}
    observed={key:(Path("/sys/fs/cgroup")/cgroup.lstrip("/")/key).read_text().strip() for key in limits}
    if observed!=limits:
        raise ValueError("SCOPE_LIMIT_MISMATCH")
    root=Path(root)
    with (root/"worker.out").open("xb") as out,(root/"worker.err").open("xb") as err:
        process=subprocess.Popen(["/usr/bin/python3","-I","-B",str(Path(__file__).with_name("limit_exec.py")),*command,"--","/usr/bin/python3.14","-I","-B","/control/fixture_worker.py",*arguments],
            stdin=subprocess.DEVNULL,stdout=out,stderr=err,env={"PATH":"/usr/bin"},
            start_new_session=True)
        try:
            process.wait(timeout=15)
        except BaseException as error:
            try:
                os.killpg(process.pid,signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=3)
            if isinstance(error,subprocess.TimeoutExpired):
                raise ValueError("E_FIXTURE_TIMEOUT") from None
            raise
    result={"exit":process.returncode,"scope_limits":observed,
            "stdout_bytes":(root/"worker.out").stat().st_size,"stderr_bytes":(root/"worker.err").stat().st_size}
    with (root/"worker.execution.json").open("x") as stream:
        json.dump(result,stream,sort_keys=True)
    return result

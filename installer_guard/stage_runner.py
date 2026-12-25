"""Offline stage coordinator and read-only installation audit.

Only synthetic transports/clients are executable here. No production resolver,
installer argv or execution authority is provisioned; run_production always denies.
"""
from dataclasses import dataclass
import base64
import csv
from email.parser import BytesParser
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import re
import signal
import ssl
import stat
import subprocess
import sys
import time
from . import ca_artifact as ca
from .acquisition import acquire_fixture, observe_install_transfer_fixture

@dataclass(frozen=True)
class TrustInputs:
    pem: bytes
    evidence: ca.Evidence
    authority: ca.FixtureAuthority

@dataclass(frozen=True)
class FixtureInstall:
    root: Path | None = None
    mode: str = "pass"
    receipt_mode: str = "full"


def _json(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")

def sterile_environment(inherited=None):
    """Observe the real parent environment; caller subsets cannot hide overrides."""
    if inherited is not None and (type(inherited) is not dict or inherited):
        raise ValueError("E_ENVIRONMENT")
    exact={"SSL_CERT_FILE","SSL_CERT_DIR","REQUESTS_CA_BUNDLE","CURL_CA_BUNDLE",
        "SSLKEYLOGFILE","OPENSSL_CONF","OPENSSL_MODULES","NETRC","NO_PROXY",
        "HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","LD_PRELOAD","LD_LIBRARY_PATH",
        "PYTHONPATH","PYTHONHOME","PYTHONSTARTUP","PYTHONUSERBASE","PYTHONINSPECT"}
    if any(key.upper() in exact or key.upper().startswith(("UV_","PIP_","VORTEX_GPU_"))
           for key in os.environ):
        raise ValueError("E_ENVIRONMENT")
    return {"PATH":"/empty","HOME":"/work/home","TMPDIR":"/tmp","LANG":"C","LC_ALL":"C"}

def run_production(*args,**kwargs):
    raise ValueError("E_LIVE_DISABLED")

def _regular(path,limit,root=None):
    """Read one stable owner-controlled regular file; no symlink ancestors."""
    path=Path(path)
    if not path.is_absolute() or path.resolve()!=path:raise ValueError("E_FS")
    for ancestor in (path.parent,*path.parents):
        info=ancestor.lstat()
        if stat.S_ISLNK(info.st_mode):raise ValueError("E_FS")
        if root is not None and ancestor==root:break
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        before=os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid!=os.getuid() or
                before.st_nlink!=1 or before.st_mode&0o022 or before.st_size>limit):
            raise ValueError("E_FS")
        chunks=[];size=0
        while True:
            part=os.read(fd,min(65536,limit-size+1))
            if not part:break
            size+=len(part)
            if size>limit:raise ValueError("E_FS")
            chunks.append(part)
        after=os.fstat(fd)
        if (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):
            raise ValueError("E_FS")
        return b"".join(chunks)
    finally:os.close(fd)

def _strict(data):
    def pairs(items):
        result={}
        for key,value in items:
            if key in result:raise ValueError("E_RECEIPT")
            result[key]=value
        return result
    return json.loads(data,object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(ValueError("E_RECEIPT")))

def validate_fixture_receipts(rows,observed,*,stage="B"):
    """Validate read evidence only; never write or fill a missing receipt hash."""
    if (type(observed) is not dict or set(observed)!={"scope","packages","direct_urls"} or
            observed["scope"]!="synthetic-fixture"):
        raise ValueError("E_RECEIPT")
    packages={r["name"]:r["version"] for r in rows}
    if observed["packages"]!=packages or type(observed["direct_urls"]) is not dict or set(observed["direct_urls"])!=set(packages):
        raise ValueError("E_RECEIPT")
    full=True
    for row in rows:
        record=observed["direct_urls"][row["name"]]
        if type(record) is not dict or set(record)!={"url","archive_info"} or record["url"]!=row["url"]:
            raise ValueError("E_RECEIPT")
        archive=record["archive_info"]
        if type(archive) is not dict or set(archive)-{"hash","hashes"}:raise ValueError("E_RECEIPT")
        expected=row["sha256"]
        hashes=archive.get("hashes",{})
        if type(hashes) is not dict:raise ValueError("E_RECEIPT")
        digest=hashes.get("sha256")
        if digest is None and type(archive.get("hash")) is str and archive["hash"].startswith("sha256="):
            digest=archive["hash"][7:]
        if digest is None:
            if stage!="A":raise ValueError("E_RECEIPT")
            full=False
        elif digest!=expected:raise ValueError("E_RECEIPT")
        if "hash" in archive and archive["hash"]!="sha256="+expected:raise ValueError("E_RECEIPT")
    return full

def audit_installation(rows,root,stage):
    """Audit fixture venv metadata/RECORD without importing installed packages.

    Strictly bounded RECORDs require hashes for every file except RECORD itself.
    Native installer-generated caches and real package layout compatibility are
    unqualified; this function is not used as a production execution capability.
    """
    if stage not in ("A","B","C") or type(rows) is not list or not 1<=len(rows)<=43:
        raise ValueError("E_RECEIPT")
    root=Path(root)
    if not root.is_absolute() or root.resolve()!=root or not root.is_dir():raise ValueError("E_FS")
    info=root.stat()
    if info.st_uid!=os.getuid() or info.st_mode&0o077:raise ValueError("E_FS")
    site=root/"lib"/"python3.11"/"site-packages"
    if not site.is_dir() or site.resolve()!=site:raise ValueError("E_FS")
    files=set()
    for directory,dirs,names in os.walk(site,followlinks=False):
        for name in dirs:
            p=Path(directory)/name
            if p.is_symlink() or p.stat().st_mode&0o022:raise ValueError("E_FS")
        for name in names:
            p=Path(directory)/name
            if p.is_symlink():raise ValueError("E_FS")
            files.add(p)
        if len(files)>32768:raise ValueError("E_RECORD")
    distributions=[p for p in site.iterdir() if p.name.endswith(".dist-info")]
    if len(distributions)!=len(rows):raise ValueError("E_RECEIPT")
    expected={r["name"]:r for r in rows};packages={};origins={};covered=set()
    for dist in distributions:
        metadata=BytesParser().parsebytes(_regular(dist/"METADATA",1048576,root))
        names=metadata.get_all("Name",[]);versions=metadata.get_all("Version",[])
        if len(names)!=1 or len(versions)!=1 or names[0] not in expected or names[0] in packages:
            raise ValueError("E_RECEIPT")
        row=expected[names[0]]
        if versions[0]!=row["version"]:raise ValueError("E_RECEIPT")
        packages[names[0]]=versions[0]
        origins[names[0]]=_strict(_regular(dist/"direct_url.json",8192,root))
        record=dist/"RECORD";raw=_regular(record,1048576,root);seen=set()
        for entry in csv.reader(io.StringIO(raw.decode("utf-8"),newline="")):
            if len(entry)!=3:raise ValueError("E_RECORD")
            name,digest,length=entry
            if not name or "\\" in name or name.startswith("/") or "\0" in name:raise ValueError("E_RECORD")
            file=(site/name).resolve()
            if not file.is_relative_to(root) or file in seen:raise ValueError("E_RECORD")
            seen.add(file)
            # Resolve never authorizes symlinks; walk original component path.
            unresolved=site/name
            for ancestor in (unresolved,*unresolved.parents):
                if ancestor.is_symlink():raise ValueError("E_RECORD")
                if ancestor==root:break
            if file==record:
                if digest or length:raise ValueError("E_RECORD")
            else:
                if not digest.startswith("sha256=") or not length.isdecimal():raise ValueError("E_RECORD")
                data=_regular(file,1024*1024,root)
                measured=base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
                if digest!="sha256="+measured or length!=str(len(data)):raise ValueError("E_RECORD")
            covered.add(file)
        if not {dist/"METADATA",dist/"direct_url.json",record}<=seen:raise ValueError("E_RECORD")
    if files!={p for p in covered if p.is_relative_to(site)}:raise ValueError("E_RECORD")
    full=validate_fixture_receipts(rows,{"scope":"synthetic-fixture","packages":packages,"direct_urls":origins},stage=stage)
    return {"scope":"synthetic-fixture","packages":packages,"full_receipts":full,"record_checked":True}

def _trust(inputs,parent):
    if type(inputs) is not TrustInputs:raise ValueError("E_CA_POLICY")
    if parent.bindings["source_sha"]!=ca.PUBLIC_SOURCE:raise ValueError("E_CA_POLICY")
    assessment=ca.assess_artifact(inputs.pem,inputs.evidence,inputs.authority)
    if (assessment.scope!="synthetic-fixture" or assessment.artifact_sha256!=parent.bindings["ca_sha"] or
            assessment.state not in (ca.State.CERTIFICATE_POLICY_REVIEWED,ca.State.CLIENT_TESTED)):
        raise ValueError("E_CA_POLICY")
    return assessment

def _immutable(parent,name,payload):
    if name not in ("stage-result.json","quarantine.json"):raise ValueError("E_EVIDENCE")
    data=_json({"payload":payload,"sha256":hashlib.sha256(_json(payload)).hexdigest()})
    if len(data)>16384:raise ValueError("E_EVIDENCE")
    temporary=".evidence-"+secrets.token_hex(16);fd=None
    try:
        fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=parent._root)
        view=memoryview(data)
        while view:
            n=os.write(fd,view)
            if n<=0:raise ValueError("E_EVIDENCE")
            view=view[n:]
        os.fsync(fd);os.close(fd);fd=None
        os.link(temporary,name,src_dir_fd=parent._root,dst_dir_fd=parent._root,follow_symlinks=False)
        os.fsync(parent._root)
    finally:
        if fd is not None:os.close(fd)
        try:os.unlink(temporary,dir_fd=parent._root)
        except FileNotFoundError:pass

_FIXTURE_CHILD = 'import os,sys,time,resource,json,hashlib,base64,csv\nfrom pathlib import Path\nresource.setrlimit(resource.RLIMIT_AS,(int(sys.argv[2]),int(sys.argv[2])))\nmode=sys.argv[1]\nif mode=="memory-probe":\n print(json.dumps({"scope":"synthetic-fixture","address_space_bytes":resource.getrlimit(resource.RLIMIT_AS)[0],\n "host_paths_hidden":all(not Path(p).exists() for p in ("/home","/mnt","/root","/private")),\n "external_routes":len(Path("/proc/net/route").read_text().splitlines())-1}),flush=True);sys.exit(0)\nraw=sys.stdin.buffer.read(2*1024*1024+1)\nif len(raw)>2*1024*1024:sys.exit(6)\npayload=json.loads(raw) if raw else None\nroot=Path("/tmp/fixture-output/active") if payload else None\nif payload:\n    if payload["scope"]!="synthetic-fixture":sys.exit(6)\n    root.mkdir(mode=0o700)\n    (root/"partial").write_bytes(b"incomplete synthetic fixture")\nif mode=="fail":sys.exit(7)\nif mode=="fork":\n    p=os.fork()\n    if not p:time.sleep(10);os._exit(0)\nif mode in ("timeout","fork"):time.sleep(10)\nif payload:\n    site=root/"lib"/"python3.11"/"site-packages"\n    site.mkdir(parents=True,mode=0o700)\n    for item in payload["material"]:\n        row=item["row"];body=base64.b64decode(item["body"],validate=True)\n        actual=hashlib.sha256(body).hexdigest()\n        if actual!=row["sha256"] or len(body)!=row["size_bytes"]:sys.exit(6)\n        package=site/row["name"];package.mkdir(mode=0o700)\n        artifact=package/"fixture_payload.bin";artifact.write_bytes(body)\n        dist=site/(row["name"]+"-"+row["version"]+".dist-info");dist.mkdir(mode=0o700)\n        metadata=dist/"METADATA";metadata.write_text("Name: "+row["name"]+"\\nVersion: "+row["version"]+"\\n",encoding="utf-8")\n        url=dist/"direct_url.json"\n        archive={} if payload["receipt_mode"]=="hashless" else {"hashes":{"sha256":actual}}\n        url.write_text(json.dumps({"url":item["url"],"archive_info":archive}),encoding="utf-8")\n        record=dist/"RECORD"\n        with record.open("w",newline="") as stream:\n            writer=csv.writer(stream)\n            for file in (artifact,metadata,url):\n                data=file.read_bytes()\n                digest=base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()\n                writer.writerow([file.relative_to(site).as_posix(),"sha256="+digest,str(len(data))])\n            writer.writerow([record.relative_to(site).as_posix(),"",""])\n    (root/"partial").unlink()\n    capture={"scope":"synthetic-fixture","launch_token":payload["launch_token"],"input_sha256":hashlib.sha256(raw).hexdigest()}\n    (root/"capture.json").write_text(json.dumps(capture),encoding="utf-8")\n    print(json.dumps(capture),flush=True)\n'

def _code_digest(path,expected=None):
    """Stable measurement of an explicit trusted source/executable, not PATH."""
    path=Path(path).resolve()
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size>32*1024**2 or before.st_uid not in (0,os.getuid()):
            raise ValueError("E_EXECUTABLE")
        h=hashlib.sha256()
        while True:
            chunk=os.read(fd,65536)
            if not chunk:break
            h.update(chunk)
        after=os.fstat(fd)
        if (before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):
            raise ValueError("E_EXECUTABLE")
        if expected is not None and h.hexdigest()!=expected:raise ValueError("E_EXECUTABLE")
        return h.hexdigest()
    finally:os.close(fd)

def run_process_fixture(mode,timeout=1,*,memory_bytes=268435456,workspace=None,payload=None):
    """Launch only the fixed fixture producer in isolated PID/net namespaces."""
    if (mode not in ("pass","fail","timeout","fork","memory-probe") or type(timeout) not in (int,float) or not 0<timeout<=3 or
            type(memory_bytes) is not int or not 16*1024**2<=memory_bytes<=268435456):
        raise ValueError("E_FIXTURE_ARGUMENT")
    executable=Path(sys.executable).resolve()
    helper=Path(__file__).with_name("limit_exec.py")
    digest=_code_digest(executable)
    helper_digest=_code_digest(helper,"0da9c45505f40ebc83eefe559519eeced9db49c785a4320e24ebf0adcfcee27a")
    from . import sandbox
    # Same narrow library boundary as the reviewed namespace fixture. No host
    # home, checkout, credential directories, DNS files or GPU devices are bound.
    command=[str(executable),"-I","-B",str(helper),"/usr/bin/bwrap",
        "--unshare-user","--unshare-net","--unshare-pid","--unshare-ipc","--unshare-uts","--unshare-cgroup",
        "--disable-userns","--assert-userns-disabled","--uid",str(os.getuid()),"--gid",str(os.getgid()),
        "--cap-drop","ALL","--clearenv","--die-with-parent","--new-session",
        "--size","8388608","--tmpfs","/","--dir","/usr/lib/x86_64-linux-gnu","--dir","/lib64",
        "--symlink","usr/lib","/lib","--dir","/dev","--dev-bind","/dev/null","/dev/null",
        "--proc","/proc","--remount-ro","/proc","--size","4194304","--tmpfs","/tmp"]
    if executable==Path("/usr/bin/python3.14"):
        command+=["--ro-bind",str(executable),str(executable),
            "--ro-bind","/usr/lib/python3.14","/usr/lib/python3.14"]
        child_executable=str(executable)
    elif digest=="6145fea0259d56765987ab1c5a3bd82de22bacade83d34f356261376c4a5430e":
        command+=["--ro-bind",str(executable.parent.parent),"/runtime/python"]
        child_executable="/runtime/python/bin/python3.11"
    else:raise ValueError("E_EXECUTABLE")
    for name in sandbox.LIBRARIES:
        library=(sandbox.LIBROOT/name).resolve(strict=True);info=library.stat()
        if info.st_uid!=0 or info.st_mode&0o022:raise ValueError("E_EXECUTABLE")
        command+=["--ro-bind",str(library),str(sandbox.LIBROOT/name)]
    loader=(sandbox.LIBROOT/"ld-linux-x86-64.so.2").resolve(strict=True)
    if loader.stat().st_uid!=0 or loader.stat().st_mode&0o022:raise ValueError("E_EXECUTABLE")
    command+=["--ro-bind",str(loader),"/lib64/ld-linux-x86-64.so.2"]
    if payload is not None:
        if workspace is None or Path(workspace).resolve()!=Path(workspace) or (Path(workspace)/"active").exists():
            raise ValueError("E_FRESH_WORKSPACE")
        command+=["--bind",str(workspace),"/tmp/fixture-output"]
    command+=["--remount-ro","/","--",child_executable,"-I","-B","-S","-c",_FIXTURE_CHILD,mode,str(memory_bytes)]
    raw=_json(payload) if payload is not None else b""
    if len(raw)>2*1024**2:raise ValueError("E_FIXTURE_SIZE")
    process=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
        env={"PATH":"/empty","LANG":"C","LC_ALL":"C"},start_new_session=True)
    try:
        try:stdout,_=process.communicate(input=raw,timeout=timeout)
        except subprocess.TimeoutExpired:raise ValueError("E_FIXTURE_TIMEOUT") from None
        if process.returncode:raise ValueError("E_FIXTURE_NATIVE")
        if len(stdout)>4096:raise ValueError("E_FIXTURE_OUTPUT")
        _code_digest(executable,digest);_code_digest(helper,helper_digest)
        if mode=="memory-probe":
            observed=_strict(stdout)
            if observed!={"scope":"synthetic-fixture","address_space_bytes":memory_bytes,"host_paths_hidden":True,"external_routes":0}:
                raise ValueError("E_FIXTURE_MEMORY")
            return observed
        if payload is not None:
            observed=_strict(stdout)
            if (observed.get("scope")!="synthetic-fixture" or observed.get("launch_token")!=payload["launch_token"] or
                    observed.get("input_sha256")!=hashlib.sha256(raw).hexdigest()):
                raise ValueError("E_FIXTURE_CAPTURE")
            return observed
        return {"scope":"synthetic-fixture","returncode":0}
    finally:
        try:os.killpg(process.pid,signal.SIGKILL)
        except ProcessLookupError:pass
        process.communicate(timeout=2)

_PROOF_ISSUER=object()
class StageProof:
    """Opaque process-local fixture capability issued only after Stage B audit."""
    def __init__(self,*args,**kwargs):raise TypeError("fixture Stage B issuer required")
    def __del__(self):
        fd=getattr(self,"_fd",None)
        if fd is not None:
            os.close(fd);self._fd=None
        root=getattr(self,"_root_fd",None)
        if root is not None:os.close(root);self._root_fd=None

def _issue_b(parent,payload,review_sha):
    result=object.__new__(StageProof)
    result._fd=os.open("stage-result.json",os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=parent._root)
    result._root_fd=os.dup(parent._root);result._policy=parent.policy
    result._environment_inode=os.stat("active",dir_fd=parent._root,follow_symlinks=False).st_ino
    result._issuer=_PROOF_ISSUER;result._pid=os.getpid();result._review_sha=review_sha
    result._digest=hashlib.sha256(os.pread(result._fd,16385,0)).hexdigest()
    return result

def _prior_b(proof,rows,parent,review_sha):
    if type(proof) is not StageProof or getattr(proof,"_issuer",None) is not _PROOF_ISSUER or proof._pid!=os.getpid():
        raise ValueError("E_STAGE_B")
    if proof._review_sha!=review_sha:raise ValueError("E_STAGE_B")
    fd=os.open("budget.json",os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=proof._root_fd)
    try:budget=_strict(os.read(fd,16385))
    finally:os.close(fd)
    state=budget["data"]
    if (hashlib.sha256(_json(state)).hexdigest()!=budget["sha256"] or state["state"]!="fixture-complete" or
            state["completion"]!=proof._digest or state["policy"]!=proof._policy or
            os.stat("active",dir_fd=proof._root_fd,follow_symlinks=False).st_ino!=proof._environment_inode):
        raise ValueError("E_STAGE_B")
    raw=os.pread(proof._fd,16385,0);info=os.fstat(proof._fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or len(raw)>16384 or hashlib.sha256(raw).hexdigest()!=proof._digest:
        raise ValueError("E_STAGE_B")
    envelope=_strict(raw);payload=envelope["payload"]
    from .relay import environment_identity
    pip=next((row for row in rows if row["name"]=="pip"),None)
    if (payload.get("environment_identity")!=environment_identity(proof._root_fd) or pip is None or pip["version"]!="26.3" or envelope.get("sha256")!=hashlib.sha256(_json(payload)).hexdigest() or
        payload.get("scope")!="synthetic-fixture" or payload.get("stage")!="B" or
        payload.get("source_sha")!=parent.bindings["source_sha"] or payload.get("ca_sha")!=parent.bindings["ca_sha"] or
        payload.get("full_receipts") is not True or payload.get("fixture_complete") is not True or payload.get("pip")!=pip):
        raise ValueError("E_STAGE_B")

def _quarantine(parent):
    inode=None
    try:
        info=os.stat("active",dir_fd=parent._root,follow_symlinks=False)
        if not stat.S_ISDIR(info.st_mode):raise ValueError("E_QUARANTINE")
        inode=info.st_ino
        # Both resolved names are fixed children of the trusted owner-only run.
        if (parent.root/"active").resolve()!=parent.root/"active":raise ValueError("E_QUARANTINE")
        if os.path.lexists(parent.root/"quarantine"):raise ValueError("E_QUARANTINE")
        os.rename("active","quarantine",src_dir_fd=parent._root,dst_dir_fd=parent._root)
        os.fsync(parent._root)
    except FileNotFoundError:pass
    try:_immutable(parent,"quarantine.json",{"scope":"synthetic-fixture","state":"incomplete-quarantined",
        "environment":"quarantine" if inode is not None else None,"environment_inode":inode,
        "source_sha":parent.bindings["source_sha"],"ca_sha":parent.bindings["ca_sha"]})
    except FileExistsError:pass

def run_fixture_stage(rows,store,parent,acquirer,installer,installation,*,trust=None,prior_b=None):
    """Execute a fixed producer, then read its fresh raw fixture receipts/RECORD."""
    if parent.snapshot()["state"] in ("transfers-complete","fixture-complete","failed"):
        raise ValueError("E_RUN_TERMINAL")
    try:
        sterile_environment();assessment=_trust(trust,parent)
    except Exception:
        parent.fail();raise ValueError("E_CA_POLICY") from None
    try:
        if (type(rows) is not list or not 1<=len(rows)<=43 or store.inventory.kind!="synthetic-fixture" or
                type(installation) is not FixtureInstall):
            raise ValueError("E_LIVE_DISABLED")
        if (len({row["name"] for row in rows})!=len(rows) or len({row["sha256"] for row in rows})!=len(rows) or
                len(rows)!=len(store.inventory._rows)):
            raise ValueError("E_INVENTORY")
        if installation.mode not in ("pass","fail","timeout","fork") or installation.receipt_mode not in ("full","hashless"):
            raise ValueError("E_FIXTURE_ARGUMENT")
        for row in rows:
            if row["size_bytes"]>524288:raise ValueError("E_FIXTURE_SIZE")
            if (not re.fullmatch(r"[a-z0-9]+(?:[-_.][a-z0-9]+)*",row["name"]) or
                    not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}",row["version"])):
                raise ValueError("E_STAGE_PACKAGE")
            store.inventory.bind(row)
        if parent.limits.stage in ("A","B") and (len(rows)!=1 or rows[0]["name"]!="pip" or rows[0]["version"]!="26.3"):
            raise ValueError("E_STAGE_PACKAGE")
        if parent.limits.stage=="C":_prior_b(prior_b,rows,parent,assessment.review_sha256)
        active=parent.root/"active"
        if installation.root is not None and Path(installation.root)!=active:raise ValueError("E_FRESH_WORKSPACE")
        if os.path.lexists(active) or os.path.lexists(parent.root/"quarantine"):raise ValueError("E_FRESH_WORKSPACE")
        parent.begin("acquisition")
        receipts=[acquire_fixture(row,store,parent,acquirer) for row in rows]
        for row in rows:
            if store.state(row)!="retained-readback-verified":raise ValueError("E_READBACK")
        # Account reused CAS contents too: a new parent cannot pretend that a
        # shared retained body consumes no workspace. Reserve all known producer
        # output plus conservative per-distribution blocks before installer I/O.
        reused=sum(((r.size_bytes+4095)//4096)*4096+16384 for r in receipts if r.reused)
        if reused:parent.reserve_disk(reused)
        output=sum(((row["size_bytes"]+4095)//4096)*4096+32768 for row in rows)+65536
        parent.reserve_disk(output,area="installation")
        parent.finish_pass();_trust(trust,parent);parent.begin("installation")
        material=[]
        for row in rows:
            captured=observe_install_transfer_fixture(row,parent,installer,inventory=store.inventory,capture_body=True)
            material.append({"row":row,"url":captured.original_url,"body":base64.b64encode(captured.body).decode()})
        if sum(row["size_bytes"] for row in rows)>1024**2:raise ValueError("E_FIXTURE_SIZE")
        launch={"scope":"synthetic-fixture","launch_token":secrets.token_hex(32),"material":material,
                "receipt_mode":installation.receipt_mode}
        run_process_fixture(installation.mode,timeout=min(3,parent.remaining_seconds()),
            memory_bytes=min(parent.limits.memory_bytes,268435456),workspace=parent.root,payload=launch)
        capture=_strict(_regular(active/"capture.json",4096,active))
        if capture.get("launch_token")!=launch["launch_token"] or capture.get("input_sha256")!=hashlib.sha256(_json(launch)).hexdigest():
            raise ValueError("E_FIXTURE_CAPTURE")
        audited=audit_installation(rows,active,parent.limits.stage)
        for row in rows:
            if store.state(row)!="retained-readback-verified":raise ValueError("E_READBACK")
        final=_trust(trust,parent)
        if final.review_sha256!=assessment.review_sha256:raise ValueError("E_CA_POLICY")
        payload={"scope":"synthetic-fixture","stage":parent.limits.stage,"fixture_complete":True,
            "production_installation_verified":False,"golden_approved":False,"full_receipts":audited["full_receipts"],
            "source_sha":parent.bindings["source_sha"],"ca_sha":parent.bindings["ca_sha"],
            "inventory_sha":parent.bindings["inventory_sha"],"pip":next((r for r in rows if r["name"]=="pip"),None),
            "relationship":"sha256-content-equivalence; distinct transfers","launch_token":launch["launch_token"],
            "environment_identity":parent.environment_identity()}
        _immutable(parent,"stage-result.json",payload)
        raw=os.open("stage-result.json",os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=parent._root)
        try:completion=hashlib.sha256(os.read(raw,16385)).hexdigest()
        finally:os.close(raw)
        parent.finish_pass(evidence_sha256=completion)
        if parent.limits.stage=="B":return {**payload,"proof":_issue_b(parent,payload,final.review_sha256)}
        return payload
    except BaseException as error:
        parent.fail();_quarantine(parent)
        if isinstance(error,(KeyboardInterrupt,SystemExit)):raise
        raise ValueError("E_STAGE_INCOMPLETE") from None

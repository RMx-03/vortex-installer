"""Fixture-only CONNECT relay. TLS remains opaque after SNI admission.

No production resolver or connector is provided. Injection is a trusted-host
boundary, never an installer-controlled option. This module has no live CLI.
Linux peer credentials and an isolated adapter network namespace are required.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, fields
import ipaddress
import math
import os
from pathlib import Path
import socket
import stat
import struct
import time

HOSTS = {"A": frozenset({"files.pythonhosted.org"}),
         "B": frozenset({"files.pythonhosted.org"}),
         "C": frozenset({"files.pythonhosted.org","download-r2.pytorch.org"})}
MIB = 1024 * 1024

class Denied(ValueError):
    """Stable, non-secret error code. Never embed untrusted exception text."""

def deny(code):
    raise Denied(code)

@dataclass(frozen=True)
class Budget:
    stage: str
    max_active: int
    max_total: int
    connection_seconds: float
    stage_seconds: float
    idle_seconds: float
    up_bytes: int
    down_bytes: int
    total_bytes: int
    buffer_bytes: int

    def __post_init__(self):
        if type(self.stage) is not str or self.stage not in HOSTS:
            deny("E_BUDGET")
        for field in fields(self):
            if field.name == "stage":
                continue
            value = getattr(self, field.name)
            if type(value) not in (int,float) or value <= 0 or (type(value) is float and not math.isfinite(value)):
                deny("E_BUDGET")
            if field.name not in {"connection_seconds","stage_seconds","idle_seconds"} and type(value) is not int:
                deny("E_BUDGET")
        c = self.stage == "C"
        caps = dict(max_active=2 if c else 1, max_total=128 if c else 4,
                    connection_seconds=3600 if c else 300, stage_seconds=3600 if c else 300,
                    idle_seconds=15, up_bytes=64*MIB if c else 16*MIB,
                    down_bytes=5*1024*MIB if c else 16*MIB, buffer_bytes=65536)
        if any(getattr(self,key)>limit for key,limit in caps.items()):
            deny("E_BUDGET")
        if (self.max_active>self.max_total or self.connection_seconds>self.stage_seconds
                or self.idle_seconds>self.connection_seconds
                or self.total_bytes != self.up_bytes+self.down_bytes):
            deny("E_BUDGET")


# The parent owns both subpasses. Child counters never grant a fresh run budget.
import fcntl
import hashlib
import json
import secrets
import threading
from dataclasses import asdict
from types import MappingProxyType
try:
    from installer_guard.retention import _parent, _check_dir, _check_file
except ImportError:
    from retention import _parent, _check_dir, _check_file

@dataclass(frozen=True)
class RunLimits:
    stage: str
    down_bytes: int
    up_bytes: int
    connections: int
    seconds: float
    disk_bytes: int
    memory_bytes: int

    def __post_init__(self):
        if self.stage not in HOSTS: deny("E_BUDGET")
        c=self.stage=="C"
        caps=(10*1024**3 if c else 16*MIB,128*MIB if c else 16*MIB,
              256 if c else 4,7200 if c else 300,40*1024**3 if c else 512*MIB,
              4*1024**3 if c else 512*MIB)
        for index,(name,cap) in enumerate(zip(
                ("down_bytes","up_bytes","connections","seconds","disk_bytes","memory_bytes"),caps)):
            value=getattr(self,name)
            if type(value) not in (int,float) or not math.isfinite(value) or not 0<value<=cap:
                deny("E_BUDGET")
            if name!="seconds" and type(value) is not int: deny("E_BUDGET")
        if self.memory_bytes<16*MIB: deny("E_BUDGET")

    @classmethod
    def for_stage(cls,stage):
        if stage=="C": return cls(stage,10*1024**3,128*MIB,256,7200,40*1024**3,4*1024**3)
        return cls(stage,16*MIB,16*MIB,4,300,512*MIB,512*MIB)


def environment_identity(rootfd):
    """Measure a bounded fixture tree via no-follow directory descriptors."""
    active=os.open("active",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=rootfd)
    manifest=[];budget={"entries":0,"bytes":0}
    def walk(fd,prefix,depth):
        if depth>16:deny("E_ENVIRONMENT_INTEGRITY")
        before=os.fstat(fd)
        if before.st_uid!=os.getuid() or before.st_mode&0o022:deny("E_ENVIRONMENT_INTEGRITY")
        with os.scandir(fd) as iterator:
            names=[]
            for entry in iterator:
                budget["entries"]+=1
                if budget["entries"]>2048:deny("E_ENVIRONMENT_INTEGRITY")
                names.append(entry.name)
        for name in sorted(names):
            info=os.stat(name,dir_fd=fd,follow_symlinks=False)
            relative=prefix+name
            if stat.S_ISDIR(info.st_mode):
                child=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
                try:manifest.append([relative+"/","directory"]);walk(child,relative+"/",depth+1)
                finally:os.close(child)
            elif stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid() and info.st_nlink==1 and not info.st_mode&0o022:
                if info.st_size>1024**2:deny("E_ENVIRONMENT_INTEGRITY")
                budget["bytes"]+=info.st_size
                if budget["bytes"]>4*1024**2:deny("E_ENVIRONMENT_INTEGRITY")
                child=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=fd)
                try:
                    opened=os.fstat(child)
                    if (opened.st_dev,opened.st_ino)!=(info.st_dev,info.st_ino):deny("E_ENVIRONMENT_INTEGRITY")
                    digest=hashlib.sha256();size=0
                    while True:
                        chunk=os.read(child,65536)
                        if not chunk:break
                        size+=len(chunk)
                        if size>info.st_size:deny("E_ENVIRONMENT_INTEGRITY")
                        digest.update(chunk)
                    after=os.fstat(child)
                    current=os.stat(name,dir_fd=fd,follow_symlinks=False)
                    if ((info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)!=(after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
                            or current.st_ino!=after.st_ino or size!=info.st_size):deny("E_ENVIRONMENT_INTEGRITY")
                    manifest.append([relative,size,digest.hexdigest()])
                finally:os.close(child)
            else:deny("E_ENVIRONMENT_INTEGRITY")
        after=os.fstat(fd)
        if (before.st_ino,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_ino,after.st_mtime_ns,after.st_ctime_ns):
            deny("E_ENVIRONMENT_INTEGRITY")
    try:
        walk(active,"",0)
        digest=hashlib.sha256(json.dumps(manifest,separators=(",",":"),ensure_ascii=True).encode("ascii")).hexdigest()
        return {"inode":os.fstat(active).st_ino,"sha256":digest}
    finally:os.close(active)

class ParentTransfer:
    """POSIX durable two-pass accounting, without any execution authorization.

    Trusted host owns the directory. flock and a thread lock serialize all relay
    instances. Missing/corrupt/running recovery never resets debit or resumes a
    partial installation. Policy/source/inventory/CA changes require a new run.
    """
    def __init__(self): raise TypeError("use_parent_factory")

    @staticmethod
    def _json(value):
        return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")

    @classmethod
    def create(cls,root,limits,**bindings): return cls._open(root,limits,bindings,True)
    @classmethod
    def open(cls,root,limits,**bindings): return cls._open(root,limits,bindings,False)

    @classmethod
    def _open(cls,root,limits,bindings,create):
        if type(limits) is not RunLimits: deny("E_BUDGET")
        limits.__post_init__()
        if set(bindings)!={"source_sha","inventory_sha","ca_sha"}: deny("E_BINDING")
        for key,value in bindings.items():
            length=40 if key=="source_sha" else 64
            if type(value) is not str or len(value)!=length or any(c not in "0123456789abcdef" for c in value):
                deny("E_BINDING")
        result=object.__new__(cls);result._fds=[];result._thread=threading.Lock()
        result.root=Path(root);result._limits=limits
        result._bindings=MappingProxyType(dict(bindings))
        result.policy=hashlib.sha256(cls._json(dict(limits=asdict(limits),bindings=bindings))).hexdigest()
        try:
            parent,name=_parent(str(root))
            try:
                if create: os.mkdir(name,0o700,dir_fd=parent);os.fsync(parent)
                fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
            finally:os.close(parent)
            result._root=fd;result._fds.append(fd);_check_dir(fd)
            flags=os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK
            if create:flags|=os.O_CREAT|os.O_EXCL
            lock=os.open("lock",flags,0o600,dir_fd=fd);_check_file(lock)
            result._lockfd=lock;result._fds.append(lock);os.fsync(fd)
            with result._locked():
                if create:
                    now=time.monotonic()
                    data=dict(version=1,policy=result.policy,state="planned",started=now,pass_started=now,
                        boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                        up=0,down=0,connections=0,active=0,disk=512*1024,cas=0,completion=None,
                        passes={name:dict(up=0,down=0,connections=0) for name in ("acquisition","installation")})
                    if limits.disk_bytes<data["disk"]:deny("E_DISK")
                    result._save(data)
                else:
                    data=result._load()
                    if data["state"] in ("acquisition","installation"):
                        data["state"]="failed";result._save(data);result._recover();deny("E_RUN_FAILED")
                    if data["state"]=="failed":
                        result._recover();deny("E_RUN_FAILED")
                    if data["state"]=="fixture-complete":
                        try:result._completion(data["completion"])
                        except Denied:
                            data["state"]="failed";result._save(data);result._recover();deny("E_RUN_FAILED")
                    result._check(data)
            return result
        except Denied:
            result.close();raise
        except Exception:
            result.close();deny("E_RUN_PATH")

    @property
    def bindings(self):
        return self._bindings
    @property
    def limits(self):
        return self._limits
    def remaining_seconds(self):
        with self._locked():
            data=self._load()
            try:self._check(data)
            except Denied:
                data["state"]="failed";self._save(data);raise
            now=time.monotonic()
            remaining=self.limits.seconds-(now-data["started"])
            if data["state"] in ("acquisition","installation"):
                remaining=min(remaining,(3600 if self.limits.stage=="C" else 300)-(now-data["pass_started"]))
            return max(0,remaining)
    def __enter__(self):return self
    def __exit__(self,*args):self.close()
    def close(self):
        while self._fds:os.close(self._fds.pop())

    class _Lock:
        def __init__(self,parent):self.parent=parent;self.held=False
        def __enter__(self):
            p=self.parent
            if not p._fds:deny("E_RUN_CLOSED")
            if not p._thread.acquire(False):deny("E_RUN_BUSY")
            try:
                fcntl.flock(p._lockfd,fcntl.LOCK_EX|fcntl.LOCK_NB);self.held=True
                _check_dir(p._root);_check_file(p._lockfd)
            except Exception:
                if self.held:fcntl.flock(p._lockfd,fcntl.LOCK_UN)
                p._thread.release();deny("E_RUN_BUSY")
        def __exit__(self,*args):
            fcntl.flock(self.parent._lockfd,fcntl.LOCK_UN);self.parent._thread.release()
    def _locked(self):return self._Lock(self)

    def _load(self):
        try:
            fd=os.open("budget.json",os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=self._root)
            try:_check_file(fd);raw=os.read(fd,16385)
            finally:os.close(fd)
            def pairs(items):
                result={}
                for k,v in items:
                    if k in result:raise ValueError()
                    result[k]=v
                return result
            envelope=json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(ValueError()))
            data=envelope["data"]
            if (len(raw)>16384 or set(envelope)!={"data","sha256"} or
                hashlib.sha256(self._json(data)).hexdigest()!=envelope["sha256"] or
                data["policy"]!=self.policy or set(data)!={"version","policy","state","started","pass_started","boot","up","down","connections","active","disk","cas","completion","passes"} or
                data["version"]!=1 or data["state"] not in {"planned","acquisition","acquired","installation","transfers-complete","fixture-complete","failed"}):
                deny("E_RUN_CORRUPT")
            if any(type(data[k]) is not int or data[k]<0 for k in ("up","down","connections","active","disk","cas")):
                deny("E_RUN_CORRUPT")
            if (set(data["passes"])!={"acquisition","installation"} or any(
                    set(value)!={"up","down","connections"} or any(type(v) is not int or v<0 for v in value.values())
                    for value in data["passes"].values())):deny("E_RUN_CORRUPT")
            for key in ("started","pass_started"):
                if type(data[key]) not in (int,float) or not math.isfinite(data[key]):deny("E_RUN_CORRUPT")
            return data
        except Denied:raise
        except Exception:deny("E_RUN_CORRUPT")

    def _save(self,data):
        name=".budget-"+secrets.token_hex(16);fd=None
        try:
            raw=self._json({"data":data,"sha256":hashlib.sha256(self._json(data)).hexdigest()})
            if len(raw)>16384:deny("E_RUN_CORRUPT")
            fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=self._root)
            _check_file(fd)
            view=memoryview(raw)
            while view:
                written=os.write(fd,view)
                if written<=0:deny("E_RUN_IO")
                view=view[written:]
            os.fsync(fd);os.close(fd);fd=None
            try:
                old=os.open("budget.json",os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=self._root)
                try:_check_file(old)
                finally:os.close(old)
            except FileNotFoundError:pass
            os.replace(name,"budget.json",src_dir_fd=self._root,dst_dir_fd=self._root);os.fsync(self._root)
        except Denied:raise
        except Exception:deny("E_RUN_IO")
        finally:
            if fd is not None:os.close(fd)
            try:os.unlink(name,dir_fd=self._root)
            except FileNotFoundError:pass

    def _check(self,data):
        if data["state"]=="failed":deny("E_RUN_FAILED")
        now=time.monotonic()
        if (data["boot"]!=Path("/proc/sys/kernel/random/boot_id").read_text().strip() or
                now<data["started"] or now-data["started"]>=self.limits.seconds):
            deny("E_PARENT_TIMEOUT")
        if data["state"] in ("acquisition","installation"):
            cap=3600 if self.limits.stage=="C" else 300
            if now-data["pass_started"]>=min(cap,self.limits.seconds):deny("E_PARENT_TIMEOUT")

    def _event(self,action):
        with self._locked():
            data=self._load()
            try:self._check(data);action(data)
            except Denied:
                data["state"]="failed";self._save(data);raise
            self._save(data)
    def snapshot(self):
        with self._locked():return self._load()
    def fail(self):
        with self._locked():
            data=self._load();data["state"]="failed";self._save(data)
    def begin(self,phase):
        def action(data):
            if (phase=="acquisition" and data["state"]!="planned" or
                    phase=="installation" and data["state"]!="acquired" or
                    phase not in ("acquisition","installation")):deny("E_PHASE")
            data["state"]=phase;data["pass_started"]=time.monotonic()
        self._event(action)
    def finish_pass(self,evidence_sha256=None):
        def action(data):
            if data["active"] or data["state"] not in ("acquisition","installation"):deny("E_PHASE")
            if evidence_sha256 is not None:
                if data["state"]!="installation":deny("E_PHASE")
                self._completion(evidence_sha256)
                data["completion"]=evidence_sha256
            data["state"]=("acquired" if data["state"]=="acquisition" else
                           "fixture-complete" if evidence_sha256 is not None else "transfers-complete")
        self._event(action)
    def connect(self):
        def action(data):
            if data["state"] not in ("acquisition","installation"):deny("E_PHASE")
            p=data["passes"][data["state"]]
            if (data["active"]>= (2 if self.limits.stage=="C" else 1) or
                    data["connections"]>=self.limits.connections or p["connections"]>= (128 if self.limits.stage=="C" else 4)):
                deny("E_PARENT_CONNECTIONS")
            data["connections"]+=1;data["active"]+=1;p["connections"]+=1
        self._event(action)
    def release(self):
        with self._locked():
            data=self._load()
            if data["active"]:data["active"]-=1
            self._save(data)
    def account(self,direction,size):
        def action(data):
            if direction not in ("up","down") or type(size) is not int or size<0 or size>65536:
                deny("E_PARENT_BYTES")
            if data["state"] not in ("acquisition","installation"):deny("E_PHASE")
            p=data["passes"][data["state"]]
            data[direction]+=size;p[direction]+=size
            cap=self.limits.up_bytes if direction=="up" else self.limits.down_bytes
            pass_cap=(64*MIB if direction=="up" else 5*1024**3) if self.limits.stage=="C" else 16*MIB
            if data[direction]>cap or p[direction]>pass_cap:deny("E_PARENT_BYTES")
        self._event(action)
    def reserve_disk(self,size,area="compressed"):
        def action(data):
            if (type(size) is not int or size<0 or area not in ("compressed","installation") or
                    data["disk"]+size>self.limits.disk_bytes or
                    (area=="compressed" and data["cas"]+size>4*1024**3)):
                deny("E_DISK")
            data["disk"]+=size
            if area=="compressed":data["cas"]+=size
        self._event(action)

    def environment_identity(self):
        return environment_identity(self._root)

    def _completion(self,digest):
        if type(digest) is not str or len(digest)!=64 or any(c not in "0123456789abcdef" for c in digest):
            deny("E_RUN_CORRUPT")
        try:
            fd=os.open("stage-result.json",os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=self._root)
            try:
                _check_file(fd);raw=os.read(fd,16385)
                if len(raw)>16384 or hashlib.sha256(raw).hexdigest()!=digest:deny("E_RUN_CORRUPT")
                envelope=json.loads(raw)
                payload=envelope["payload"]
                if (envelope["sha256"]!=hashlib.sha256(self._json(payload)).hexdigest() or
                        payload.get("scope")!="synthetic-fixture" or payload.get("stage")!=self.limits.stage or
                        payload.get("source_sha")!=self.bindings["source_sha"] or
                        payload.get("inventory_sha")!=self.bindings["inventory_sha"] or
                        payload.get("ca_sha")!=self.bindings["ca_sha"] or
                        payload.get("environment_identity")!=self.environment_identity()):
                    deny("E_ENVIRONMENT_INTEGRITY")
            finally:os.close(fd)
        except Denied:raise
        except Exception:deny("E_RUN_CORRUPT")

    def _recover(self):
        """Idempotent failed-run quarantine; never resumes or repairs acceptance."""
        inode=None
        try:
            info=os.stat("active",dir_fd=self._root,follow_symlinks=False)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or
                    (self.root/"active").resolve()!=self.root/"active"):
                deny("E_RUN_CORRUPT")
            if os.path.lexists(self.root/"quarantine"):deny("E_RUN_CORRUPT")
            os.rename("active","quarantine",src_dir_fd=self._root,dst_dir_fd=self._root)
            os.fsync(self._root)
        except FileNotFoundError:pass
        try:
            info=os.stat("quarantine",dir_fd=self._root,follow_symlinks=False)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or
                    (self.root/"quarantine").resolve()!=self.root/"quarantine"):
                deny("E_RUN_CORRUPT")
            inode=info.st_ino
        except FileNotFoundError:pass
        raw=self._json({"state":"failed","reason":"interrupted-fixture","environment_inode":inode})
        try:
            old=os.open("recovery.json",os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=self._root)
            try:
                _check_file(old)
                if os.read(old,16385)!=raw:deny("E_RUN_CORRUPT")
            finally:os.close(old)
            return
        except FileNotFoundError:pass
        name=".recovery-"+secrets.token_hex(16)
        fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=self._root)
        try:
            view=memoryview(raw)
            while view:
                written=os.write(fd,view)
                if written<=0:deny("E_RUN_IO")
                view=view[written:]
            os.fsync(fd)
        finally:os.close(fd)
        try:
            os.link(name,"recovery.json",src_dir_fd=self._root,dst_dir_fd=self._root,follow_symlinks=False)
            os.fsync(self._root)
        finally:
            os.unlink(name,dir_fd=self._root)
            os.fsync(self._root)


def parse_connect(data: bytes, stage: str) -> str:
    if stage not in HOSTS or len(data)>8192 or not data.endswith(b"\r\n\r\n"):
        deny("E_CONNECT")
    try:
        lines=data.decode("ascii").split("\r\n")
    except UnicodeError:
        deny("E_CONNECT")
    if any(ord(c)<32 and c not in "\r\n" for c in data.decode("ascii")):
        deny("E_CONNECT")
    allowed={host+":443":host for host in HOSTS[stage]}
    parts=lines[0].split(" ")
    if len(parts)!=3 or parts[0]!="CONNECT" or parts[2]!="HTTP/1.1" or parts[1] not in allowed:
        deny("E_AUTHORITY")
    seen=set()
    for line in lines[1:-2]:
        key,sep,value=line.partition(":")
        key=key.lower()
        if not sep or key not in {"host","user-agent","proxy-connection"} or key in seen:
            deny("E_HEADER")
        seen.add(key)
        value=value.strip(" ")
        if key=="host" and value!=parts[1]:
            deny("E_HEADER")
        if key=="proxy-connection" and value.lower()!="keep-alive":
            deny("E_HEADER")
        if len(value)>1024 or any(ord(c)<32 or ord(c)>126 for c in value):
            deny("E_HEADER")
    return allowed[parts[1]]

def freeze_dns(addresses) -> tuple[str,...]:
    if not isinstance(addresses,(list,tuple)) or not 1<=len(addresses)<=16:
        deny("E_DNS")
    result=[]
    for address in addresses:
        try:
            ip=ipaddress.ip_address(address)
        except (ValueError,TypeError):
            deny("E_DNS")
        if (ip.version!=4 or not ip.is_global or str(ip)!=address or ip.is_multicast
                or ip in ipaddress.ip_network("192.0.0.0/24")
                or ip in ipaddress.ip_network("192.88.99.0/24")):
            deny("E_DNS")
        if address not in result:
            result.append(address)
    return tuple(result)

def _hello_body(message: bytes, host: str) -> str:
    pos=0
    def take(size):
        nonlocal pos
        if size<0 or pos+size>len(message):
            deny("E_TLS")
        value=message[pos:pos+size]; pos+=size
        return value
    def number(size=2):
        return int.from_bytes(take(size),"big")
    if take(2)!=b"\x03\x03":
        deny("E_TLS")
    take(32)
    session=number(1)
    if session>32: deny("E_TLS")
    take(session)
    ciphers=number()
    if ciphers<2 or ciphers%2: deny("E_TLS")
    take(ciphers)
    if take(number(1))!=b"\0": deny("E_TLS")
    extension_size=number()
    if extension_size!=len(message)-pos: deny("E_TLS")
    seen=set(); found=None
    while pos<len(message):
        kind=number(); value=take(number())
        if kind in seen or kind in {42,0xfe0d,0xffce}: deny("E_TLS")
        seen.add(kind)
        if kind==0:
            if len(value)<5 or int.from_bytes(value[:2],"big")!=len(value)-2 or value[2]!=0 or int.from_bytes(value[3:5],"big")!=len(value)-5:
                deny("E_TLS")
            try: found=value[5:].decode("ascii")
            except UnicodeError: deny("E_TLS")
            if found!=host: deny("E_SNI")
    if found is None: deny("E_SNI")
    return found

def parse_client_hello(wire: bytes, host: str) -> str:
    if not 1<=len(wire)<=65536: deny("E_TLS")
    pos=0; message=bytearray()
    while pos<len(wire):
        if pos+5>len(wire): deny("E_TLS")
        kind,major,minor=wire[pos:pos+3]
        size=int.from_bytes(wire[pos+3:pos+5],"big");pos+=5
        if kind!=22 or major!=3 or minor not in {1,2,3} or not 1<=size<=16384 or pos+size>len(wire):
            deny("E_TLS")
        message.extend(wire[pos:pos+size]);pos+=size
        if len(message)>=4:
            expected=int.from_bytes(message[1:4],"big")+4
            if message[0]!=1 or expected>65536 or len(message)>expected: deny("E_TLS")
            if len(message)==expected:
                if pos!=len(wire): deny("E_TLS")
                return _hello_body(bytes(message[4:]),host)
    deny("E_TLS")

async def _close_writer(writer):
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(),.5)
    except (Exception,asyncio.CancelledError):
        pass

class _Service:
    def __init__(self,budget,parent=None):
        if not isinstance(budget,Budget): deny("E_BUDGET")
        # Repeat validation at the trusted boundary, including deserialized objects.
        budget.__post_init__()
        self.budget=budget
        if parent is not None and (type(parent) is not ParentTransfer or parent.limits.stage!=budget.stage):
            deny("E_BINDING")
        self.parent=parent
        self.server=None
        self.tasks=set()
        self.total=0
        self.up=0
        self.down=0
        self.errors=[]
        self.started=None
        self.timer=None
        self.closed=False

    def _error(self,code):
        # Fixed vocabulary only, capped by accepted connections plus one.
        if len(self.errors)<129: self.errors.append(code)

    def _accept(self,reader,writer):
        if (self.closed or len(self.tasks)>=self.budget.max_active or self.total>=self.budget.max_total
                or time.monotonic()-self.started>=self.budget.stage_seconds):
            writer.close()
            return
        writer.transport.set_write_buffer_limits(high=self.budget.buffer_bytes,low=0)
        if self.parent is not None:
            try:self.parent.connect()
            except Denied as error:
                self._error(str(error));writer.close();return
        self.total+=1
        task=asyncio.create_task(self._run(reader,writer))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def _run(self,reader,writer):
        try:
            remaining=min(self.budget.connection_seconds,
                    self.budget.stage_seconds-(time.monotonic()-self.started))
            if self.parent is not None:remaining=min(remaining,self.parent.remaining_seconds())
            async with asyncio.timeout(remaining):
                await self.handle(reader,writer)
        except Denied as exc:
            self._error(str(exc))
            if self.parent is not None:self.parent.fail()
        except TimeoutError:
            self._error("E_TIMEOUT")
            if self.parent is not None:self.parent.fail()
        except asyncio.CancelledError:
            self._error("E_CANCELLED")
            if self.parent is not None:self.parent.fail()
        except Exception:
            self._error("E_IO")
            if self.parent is not None:self.parent.fail()
        finally:
            await _close_writer(writer)
            if self.parent is not None:
                self.parent.release()

    def _account(self,direction,size):
        # Only the trusted relay attaches a parent. Adapter bytes are not debited
        # again; these counters observe opaque TLS ciphertext, never wheel plaintext.
        if self.parent is not None:
            self.parent.account(direction,size)
        if direction=="up":
            if self.up+size>self.budget.up_bytes: deny("E_BYTES")
            self.up+=size
        else:
            if self.down+size>self.budget.down_bytes: deny("E_BYTES")
            self.down+=size
        if self.up+self.down>self.budget.total_bytes: deny("E_BYTES")

    async def _read(self,reader,size):
        return await asyncio.wait_for(reader.read(size),self.budget.idle_seconds)

    async def _drain(self,writer):
        await asyncio.wait_for(writer.drain(),self.budget.idle_seconds)

    async def _pump(self,reader,writer,direction,account=True):
        while True:
            data=await self._read(reader,self.budget.buffer_bytes)
            if not data: return
            if account: self._account(direction,len(data))
            writer.write(data)
            await self._drain(writer)

    async def _tunnel(self,reader,writer,other_reader,other_writer):
        # No unbounded queue: each direction owns one bounded chunk and stream buffers.
        tasks=[asyncio.create_task(self._pump(reader,other_writer,"up")),
               asyncio.create_task(self._pump(other_reader,writer,"down"))]
        try:
            done,_=await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
        finally:
            for task in tasks: task.cancel()
            await asyncio.gather(*tasks,return_exceptions=True)

    async def _expire(self):
        remaining=max(0,self.budget.stage_seconds-(time.monotonic()-self.started))
        if self.parent is not None:remaining=min(remaining,self.parent.remaining_seconds())
        await asyncio.sleep(remaining)
        if self.parent is not None:self.parent.fail()
        await self.close()

    async def close(self):
        self.closed=True
        if self.server:
            # Let already accepted sockets finish transport setup before closing
            # the listener (also avoids the CPython 3.14 pending-accept race).
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            self.server.close()
        current=asyncio.current_task()
        if self.timer and self.timer is not current:
            self.timer.cancel()
            await asyncio.gather(self.timer,return_exceptions=True)
        tasks=list(self.tasks)
        for task in tasks: task.cancel()
        await asyncio.gather(*tasks,return_exceptions=True)
        if self.server:
            try:
                await asyncio.wait_for(self.server.wait_closed(),1)
            except TimeoutError:
                self._error("E_CLOSE")

class Relay(_Service):
    """Trusted component. resolver and connector must be local fixture injections."""
    def __init__(self,path,budget,*,allowed_uid=None,resolver=None,connector=None,parent=None):
        super().__init__(budget,parent)
        if resolver is None or connector is None: deny("E_LIVE_DISABLED")
        self.path=Path(path)
        self.allowed_uid=os.getuid() if allowed_uid is None and hasattr(os,"getuid") else allowed_uid
        self.resolver=resolver
        self.connector=connector
        self.snapshot={}
        self.socket_identity=None

    async def start(self):
        if self.started is not None or not hasattr(socket,"SO_PEERCRED"): deny("E_PLATFORM")
        self.started=time.monotonic()
        parent=self.path.parent
        try:
            info=parent.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid()
                    or info.st_mode & 0o077 or parent.resolve()!=parent.absolute()
                    or os.path.lexists(self.path)):
                deny("E_SOCKET_PATH")
            # Resolve/freeze all stage names once. There is no retry resolution.
            async with asyncio.timeout(min(10,self.budget.stage_seconds)):
                for host in sorted(HOSTS[self.budget.stage]):
                    self.snapshot[host]=freeze_dns(await self.resolver(host))
            sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
            try:
                sock.bind(str(self.path))
                os.chmod(self.path,0o600)
                node=self.path.lstat()
                self.socket_identity=(node.st_dev,node.st_ino)
                sock.setblocking(False)
                self.server=await asyncio.start_unix_server(self._accept,sock=sock,limit=self.budget.buffer_bytes,backlog=self.budget.max_active)
            except BaseException:
                sock.close()
                if self.socket_identity: self.path.unlink(missing_ok=True)
                raise
        except Denied: raise
        except Exception: deny("E_START")
        self.timer=asyncio.create_task(self._expire())
        return self

    async def handle(self,reader,writer):
        raw=writer.get_extra_info("socket")
        pid,uid,gid=struct.unpack("3i",raw.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        if uid!=self.allowed_uid: deny("E_PEER")
        # Read framing bytewise: pipelined TLS bytes remain in StreamReader.
        frame=bytearray()
        try:
            async with asyncio.timeout(min(5,self.budget.idle_seconds)):
                while not frame.endswith(b"\r\n\r\n"):
                    part=await reader.read(1)
                    if not part or len(frame)>=8192: deny("E_CONNECT")
                    frame.extend(part)
                host=parse_connect(bytes(frame),self.budget.stage)
        except Denied:
            writer.write(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            await self._drain(writer)
            raise
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await self._drain(writer)
        wire=bytearray(); message=bytearray()
        async with asyncio.timeout(min(5,self.budget.idle_seconds)):
            while True:
                header=await reader.readexactly(5)
                size=int.from_bytes(header[3:5],"big")
                if header[0]!=22 or header[1]!=3 or header[2] not in {1,2,3} or not 1<=size<=16384 or len(wire)+5+size>65536:
                    deny("E_TLS")
                payload=await reader.readexactly(size)
                self._account("up",size+5)
                wire.extend(header);wire.extend(payload);message.extend(payload)
                if len(message)>=4:
                    expected=int.from_bytes(message[1:4],"big")+4
                    if message[0]!=1 or expected>65536 or len(message)>expected: deny("E_TLS")
                    if len(message)==expected: break
        parse_client_hello(bytes(wire),host)
        other_writer=None
        try:
            async with asyncio.timeout(min(10,self.budget.connection_seconds)):
                # Deterministic frozen first address, no alternate routing/fallback.
                ip=self.snapshot[host][0]
                other_reader,other_writer=await self.connector(ip,443)
                peer=other_writer.get_extra_info("peername")
                if not isinstance(peer,tuple) or len(peer)<2 or peer[0]!=ip or peer[1]!=443:
                    deny("E_DESTINATION")
                transport=getattr(other_writer,"transport",None)
                if transport: transport.set_write_buffer_limits(high=self.budget.buffer_bytes,low=0)
                other_writer.write(wire)
                await self._drain(other_writer)
            await self._tunnel(reader,writer,other_reader,other_writer)
        finally:
            if other_writer: await _close_writer(other_writer)

    async def close(self):
        await super().close()
        if self.socket_identity:
            try:
                node=self.path.lstat()
                if (node.st_dev,node.st_ino)==self.socket_identity and stat.S_ISSOCK(node.st_mode):
                    self.path.unlink()
            except FileNotFoundError: pass

class Adapter(_Service):
    """Loopback forwarder; run only inside the reviewed isolated namespace."""
    def __init__(self,path,budget,*,host="127.0.0.1",port=0):
        super().__init__(budget)
        if host!="127.0.0.1" or type(port) is not int or not 0<=port<=65535: deny("E_BIND")
        self.path=str(path);self.host=host;self.port=port

    async def start(self):
        if self.started is not None: deny("E_START")
        self.started=time.monotonic()
        self.server=await asyncio.start_server(self._accept,self.host,self.port,
                family=socket.AF_INET,limit=self.budget.buffer_bytes,backlog=self.budget.max_active)
        self.port=self.server.sockets[0].getsockname()[1]
        self.timer=asyncio.create_task(self._expire())
        return self

    async def handle(self,reader,writer):
        other_writer=None
        try:
            other_reader,other_writer=await asyncio.wait_for(
                asyncio.open_unix_connection(self.path,limit=self.budget.buffer_bytes),
                min(10,self.budget.idle_seconds))
            await self._tunnel(reader,writer,other_reader,other_writer)
        finally:
            if other_writer: await _close_writer(other_writer)


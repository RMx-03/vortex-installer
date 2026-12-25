"""Local-only sandbox fixture; no upstream resolver or installer."""
import asyncio
import errno
import json
import os
import resource
from pathlib import Path
import socket
import ssl
import sys

# Exactly the reviewed source mount supplies control imports.
sys.path.insert(0,"/control")

def guards():
    expected={"HOME","LANG","LC_ALL","PATH","PWD","PYTHONHASHSEED","TMPDIR"}
    assert set(os.environ)<=expected and os.environ["PATH"]=="/empty"
    status=dict(row.split(":",1) for row in Path("/proc/self/status").read_text().splitlines() if ":" in row)
    assert status["NoNewPrivs"].strip()=="1"
    assert all(int(status[k].strip(),16)==0 for k in ("CapEff","CapPrm","CapBnd"))
    assert not any(Path(p).exists() for p in ("/mnt","/home","/init","/run","/sys","/etc/resolv.conf","/dev/dxg","/dev/nvidia0"))
    # Network namespace has no external route. Documentation-only targets never leave it.
    routes=Path("/proc/net/route").read_text().splitlines()[1:]
    assert not routes,routes
    denied=[]
    for kind in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
        with socket.socket(socket.AF_INET,kind) as stream:
            stream.settimeout(0.1)
            try:
                if kind==socket.SOCK_STREAM:
                    stream.connect(("192.0.2.1",443))
                else:
                    stream.sendto(b"x",("192.0.2.1",443))
            except OSError as error:
                assert error.errno in (errno.ENETUNREACH,errno.EHOSTUNREACH,errno.EPERM)
                denied.append(kind.name)
            else:
                raise AssertionError("DIRECT_NETWORK_BYPASS")
    visible=[]
    for name in os.listdir("/proc/self/fd"):
        try:os.readlink("/proc/self/fd/"+name)
        except FileNotFoundError:continue
        visible.append(name)
    # asyncio's eventloop may own its local epoll/socketpair, so check host FDs before creating it.
    assert sorted(visible)==["0","1","2"],visible
    space=os.statvfs("/work")
    capacity=space.f_blocks*space.f_frsize
    assert capacity==33554432
    assert resource.getrlimit(resource.RLIMIT_AS)==(268435456,268435456)
    assert resource.getrlimit(resource.RLIMIT_CPU)==(8,9)
    assert len(os.sched_getaffinity(0))==1
    return {"work_tmpfs_bytes":capacity,"memory_limit":list(resource.getrlimit(resource.RLIMIT_AS)),
            "cpu_seconds":list(resource.getrlimit(resource.RLIMIT_CPU)),"direct_denied":denied,"host_paths_hidden":True,"external_routes":0,
            "network_namespace":os.readlink("/proc/self/ns/net")}

async def main():
    import hashlib
    from relay import Adapter,Budget
    budget=Budget("A",1,4,10,20,3,1024*1024,1024*1024,2*1024*1024,4096)
    adapter=Adapter("/relay/broker.sock",budget)
    await adapter.start()
    try:
        reader,writer=await asyncio.open_connection("127.0.0.1",adapter.port)
        try:
            host="files.pythonhosted.org"
            writer.write(("CONNECT "+host+":443 HTTP/1.1\r\nHost: "+host+":443\r\n\r\n").encode())
            await writer.drain()
            response=await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"),3)
            assert response==b"HTTP/1.1 200 Connection Established\r\n\r\n"
            context=ssl.create_default_context(cafile="/fixture.crt")
            context.minimum_version=ssl.TLSVersion.TLSv1_2
            await writer.start_tls(context,server_hostname=host,ssl_handshake_timeout=3)
            secure=writer.get_extra_info("ssl_object")
            assert secure.version() in ("TLSv1.2","TLSv1.3")
            writer.write(("GET /synthetic.whl HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n").encode())
            await writer.drain()
            head=await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"),3)
            assert len(head)<=1024 and head.startswith(b"HTTP/1.1 200 OK\r\n")
            body=await asyncio.wait_for(reader.read(129),3)
            assert 0<len(body)<=128
            return {"tls":secure.version(),"sha256":hashlib.sha256(body).hexdigest(),
                    "body_bytes":len(body),"body_hex":body.hex(),"adapter_connections":adapter.total}
        finally:
            writer.close()
            try:await writer.wait_closed()
            except OSError:pass
    finally:
        await adapter.close()

if __name__=="__main__":
    try:
        observed=guards()
        result=asyncio.run(main())
        print(json.dumps({"guards":observed,"fixture":result}),flush=True)
    except Exception:
        print(json.dumps({"failure":"E_FIXTURE_FAILURE"}),file=sys.stderr,flush=True)
        raise SystemExit(1) from None

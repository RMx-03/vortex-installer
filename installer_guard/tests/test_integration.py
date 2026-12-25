"""End-to-end local TLS through isolated adapter and host fixture relay."""
import asyncio
import hashlib
import json
import io
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest

import relay
from retention import Inventory,RetentionStore
from sandbox import run_fixture

HOST="files.pythonhosted.org"
BODY=b"small synthetic wheel-like fixture\n"

class FixturePeer:
    """Test-only mapping, never a production connector or DNS function."""
    def __init__(self,writer):
        self.writer=writer
        self.transport=writer.transport
    def get_extra_info(self,name,*args):
        return ("93.184.216.34",443) if name=="peername" else self.writer.get_extra_info(name,*args)
    def __getattr__(self,name):
        return getattr(self.writer,name)

@unittest.skipUnless(sys.platform=="linux" and Path("/usr/bin/bwrap").exists(),"Linux Bubblewrap fixture required")
class NamespaceIntegration(unittest.IsolatedAsyncioTestCase):
    async def test_tls_namespace_and_cleanup(self):
        if not Path("/proc/self/cgroup").read_text().strip().split("/")[-1].startswith("vortex-guard-"):
            self.skipTest("run in the bounded fixture scope")
        with tempfile.TemporaryDirectory(prefix="vortex-guard-") as tmp:
            root=Path(tmp)
            root.chmod(0o700)
            (root/"relay").mkdir(mode=0o700)
            subprocess.run(["/usr/bin/openssl","req","-x509","-newkey","rsa:2048","-noenc","-config","/dev/null",
                "-subj","/CN="+HOST,"-addext","subjectAltName=DNS:"+HOST,"-days","1",
                "-keyout",str(root/"fixture.key"),"-out",str(root/"fixture.crt")],
                env={"PATH":"/usr/bin","LC_ALL":"C"},stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5,check=True)
            server_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.load_cert_chain(root/"fixture.crt",root/"fixture.key")
            observed=[]
            async def endpoint(reader,writer):
                try:
                    request=await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"),3)
                    observed.append(request)
                    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: "+str(len(BODY)).encode()+b"\r\nConnection: close\r\n\r\n"+BODY)
                    await writer.drain()
                    await asyncio.wait_for(reader.read(),3)
                finally:
                    writer.close()
                    try:await writer.wait_closed()
                    except OSError:pass
            server=await asyncio.start_server(endpoint,"127.0.0.1",0,ssl=server_context)
            port=server.sockets[0].getsockname()[1]
            calls=[]
            async def resolver(host):
                self.assertEqual(host,HOST)
                return ("93.184.216.34",)
            async def connector(ip,target_port):
                calls.append((ip,target_port))
                self.assertEqual((ip,target_port),("93.184.216.34",443))
                r,w=await asyncio.open_connection("127.0.0.1",port)
                return r,FixturePeer(w)
            budget=relay.Budget("A",1,4,10,20,3,1024*1024,1024*1024,2*1024*1024,4096)
            trusted=relay.Relay(root/"relay/broker.sock",budget,resolver=resolver,connector=connector)
            try:
                await trusted.start()
                code=Path(__file__).resolve().parents[1]
                result=await asyncio.to_thread(run_fixture,root,code,[str(port)])
                stderr=(root/"worker.err").read_text()
                self.assertEqual(result["exit"],0,stderr)
                evidence=json.loads((root/"worker.out").read_bytes())
                self.assertEqual(evidence["fixture"]["sha256"],hashlib.sha256(BODY).hexdigest())
                self.assertEqual(evidence["guards"]["external_routes"],0)
                self.assertEqual(evidence["guards"]["direct_denied"],["SOCK_STREAM","SOCK_DGRAM"])
                self.assertEqual(calls,[("93.184.216.34",443)])
                self.assertEqual(len(observed),1)
                self.assertTrue(observed[0].startswith(b"GET /synthetic.whl HTTP/1.1\r\n"))
                self.assertEqual(trusted.errors,[])
                candidate=dict(name="synthetic",version="1",filename="synthetic-1-py3-none-any.whl",
                    url="https://files.pythonhosted.org/fixture/synthetic-1-py3-none-any.whl",
                    sha256=hashlib.sha256(BODY).hexdigest(),size_bytes=len(BODY),requires=[],
                    hostname=HOST,classification="pure-python",size_source="fixture",redirect="fixture",
                    metadata_sha256="0"*64,yanked=False)
                with RetentionStore(str(root/"retained"),Inventory.fixture([candidate])) as store:
                    saved=store.retain(candidate,io.BytesIO(bytes.fromhex(evidence["fixture"]["body_hex"])))
                    self.assertEqual(Path(saved).read_bytes(),BODY)
                    self.assertEqual(store.state(candidate),"retained-readback-verified")
                print(json.dumps({"integration":"PASS","worker":evidence,"supervisor":result,
                                  "relay":{"connections":trusted.total,"up":trusted.up,"down":trusted.down}}),flush=True)
            finally:
                await trusted.close()
                server.close()
                await server.wait_closed()
            self.assertFalse((root/"relay/broker.sock").exists())
            self.assertFalse(trusted.tasks)


class DualPassParentIntegration(unittest.IsolatedAsyncioTestCase):
    async def test_two_independent_tls_passes_share_actual_ciphertext_budget(self):
        from installer_guard import relay as contract
        from installer_guard.retention import Inventory
        with tempfile.TemporaryDirectory(prefix="vortex-guard-") as tmp:
            root=Path(tmp);root.chmod(0o700)
            cert=root/"fixture.crt";key=root/"fixture.key"
            subprocess.run(["/usr/bin/openssl","req","-x509","-newkey","rsa:2048","-noenc","-config","/dev/null",
                "-keyout",str(key),"-out",str(cert),"-subj","/CN=files.pythonhosted.org",
                "-addext","subjectAltName=DNS:files.pythonhosted.org","-days","1"],
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5,check=True)
            server_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);server_context.load_cert_chain(cert,key)
            observed=[]
            async def endpoint(reader,writer):
                try:
                    request=await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"),3)
                    observed.append(request)
                    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: "+str(len(BODY)).encode()+b"\r\n\r\n"+BODY)
                    await writer.drain();await asyncio.wait_for(reader.read(),3)
                finally:
                    writer.close()
                    try:await writer.wait_closed()
                    except OSError:pass
            server=await asyncio.start_server(endpoint,"127.0.0.1",0,ssl=server_context)
            port=server.sockets[0].getsockname()[1]
            async def resolver(host):
                self.assertEqual(host,HOST);return ("93.184.216.34",)
            async def connector(ip,p):
                self.assertEqual((ip,p),("93.184.216.34",443))
                reader,writer=await asyncio.open_connection("127.0.0.1",port)
                return reader,FixturePeer(writer)
            async def settled(service):
                while service.tasks:await asyncio.sleep(.005)
            with contract.ParentTransfer.create(root/"run",
                    contract.RunLimits("A",1024*1024,1024*1024,4,12,1024*1024,32*1024*1024),
                    source_sha="a"*40,inventory_sha="b"*64,ca_sha=hashlib.sha256(cert.read_bytes()).hexdigest()) as parent:
                sums={"up":0,"down":0}
                try:
                    for index,phase in enumerate(("acquisition","installation")):
                        parent.begin(phase)
                        limits=contract.Budget("A",1,4,5,5,2,1024*1024,1024*1024,2*1024*1024,4096)
                        trusted=contract.Relay(root/("broker-"+str(index)),limits,resolver=resolver,connector=connector,parent=parent)
                        adapter=contract.Adapter(root/("broker-"+str(index)),limits)
                        await trusted.start();await adapter.start()
                        try:
                            reader,writer=await asyncio.open_connection("127.0.0.1",adapter.port)
                            writer.write(b"CONNECT files.pythonhosted.org:443 HTTP/1.1\r\nHost: files.pythonhosted.org:443\r\n\r\n")
                            await writer.drain();self.assertIn(b"200",await reader.readuntil(b"\r\n\r\n"))
                            context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);context.load_verify_locations(cafile=str(cert))
                            await writer.start_tls(context,server_hostname=HOST)
                            writer.write(b"GET /synthetic.whl HTTP/1.1\r\nHost: files.pythonhosted.org\r\n\r\n")
                            await writer.drain();await reader.readuntil(b"\r\n\r\n")
                            self.assertEqual(await reader.readexactly(len(BODY)),BODY)
                            writer.close();await writer.wait_closed()
                            await asyncio.wait_for(settled(trusted),3)
                            self.assertEqual(trusted.errors,[])
                            sums["up"]+=trusted.up;sums["down"]+=trusted.down
                        finally:await adapter.close();await trusted.close()
                        parent.finish_pass()
                    self.assertEqual(len(observed),2)
                    self.assertEqual(parent.snapshot()["connections"],2)
                    self.assertEqual(parent.snapshot()["up"],sums["up"])
                    self.assertEqual(parent.snapshot()["down"],sums["down"])
                    self.assertGreater(sums["down"],2*len(BODY))
                    self.assertEqual(parent.snapshot()["state"],"transfers-complete")
                    print("OFFLINE_TWO_PASS_TLS",json.dumps({"connections":2,"ciphertext":sums,"synthetic_body_bytes":2*len(BODY)}))
                finally:server.close();await server.wait_closed()

    async def test_silent_peer_cannot_reset_persisted_parent_deadline(self):
        from installer_guard import relay as contract
        with tempfile.TemporaryDirectory(prefix="vortex-guard-") as tmp:
            root=Path(tmp);root.chmod(0o700)
            async def resolver(host):return ("93.184.216.34",)
            async def connector(*args):raise AssertionError("silent peer reached upstream")
            with contract.ParentTransfer.create(root/"run",
                    contract.RunLimits("A",4096,4096,4,.2,1024*1024,32*1024*1024),
                    source_sha="a"*40,inventory_sha="b"*64,ca_sha="c"*64) as parent:
                parent.begin("acquisition")
                budget=contract.Budget("A",1,4,5,5,2,4096,4096,8192,1024)
                service=contract.Relay(root/"broker",budget,resolver=resolver,connector=connector,parent=parent)
                await service.start()
                reader,writer=await asyncio.open_unix_connection(root/"broker")
                try:
                    self.assertEqual(await asyncio.wait_for(reader.read(),1),b"")
                    self.assertEqual(parent.snapshot()["state"],"failed")
                    self.assertEqual(parent.snapshot()["active"],0)
                finally:
                    writer.close();await writer.wait_closed();await service.close()

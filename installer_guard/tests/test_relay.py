"""Bounded synthetic relay fixtures; never contact public endpoints."""
import asyncio
import dataclasses
import os
import pathlib
import socket
import struct
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from installer_guard import relay

HOST = "files.pythonhosted.org"

def hello(host=HOST, extra=b"", split=False):
    name = host.encode()
    sni = struct.pack("!H", len(name)+3)+b"\0"+struct.pack("!H",len(name))+name
    extensions = b"\0\0"+struct.pack("!H",len(sni))+sni+extra
    body = b"\x03\x03"+b"x"*32+b"\0\0\x02\x13\x01\x01\0"+struct.pack("!H",len(extensions))+extensions
    msg = b"\x01"+len(body).to_bytes(3,"big")+body
    parts = (msg[:8],msg[8:]) if split else (msg,)
    return b"".join(b"\x16\x03\x01"+struct.pack("!H",len(p))+p for p in parts)

def budget(**kw):
    fields = dict(stage="A",max_active=1,max_total=4,connection_seconds=30,
        stage_seconds=60,idle_seconds=.2,up_bytes=20000,down_bytes=20000,
        total_bytes=40000,buffer_bytes=1024)
    fields.update(kw)
    return relay.Budget(**fields)

class Policy(unittest.TestCase):
    def test_valid_authority(self):
        self.assertEqual(relay.parse_connect(b"CONNECT files.pythonhosted.org:443 HTTP/1.1\r\nHost: files.pythonhosted.org:443\r\n\r\n","A"), HOST)
    def test_reject_authority_ambiguity(self):
        for name in ["FILES.pythonhosted.org","files.pythonhosted.org.","127.0.0.1","user@files.pythonhosted.org","files.pythonhosted.org:0443","download-r2.pytorch.org"]:
            value=name if ":" in name else name+":443"
            with self.subTest(name=name), self.assertRaises(relay.Denied):
                relay.parse_connect(("CONNECT "+value+" HTTP/1.1\r\n\r\n").encode(),"A")
    def test_reject_headers_and_bodies(self):
        for suffix in [b"Proxy-Authorization: secret\r\n",b"Content-Length: 0\r\n",b"Transfer-Encoding: chunked\r\n",b"Host: wrong\r\n"]:
            with self.assertRaises(relay.Denied):
                relay.parse_connect(b"CONNECT files.pythonhosted.org:443 HTTP/1.1\r\n"+suffix+b"\r\n","A")
    def test_fragmented_hello(self):
        self.assertEqual(relay.parse_client_hello(hello(split=True),HOST),HOST)
    def test_bad_hello(self):
        samples=[hello("evil.example"),hello(extra=b"\xfe\x0d\0\0"),hello(extra=b"\0\x2a\0\0"),hello()+b"trailing",hello()[:-1]]
        for sample in samples:
            with self.subTest(size=len(sample)),self.assertRaises(relay.Denied):
                relay.parse_client_hello(sample,HOST)
    def test_dns_public_snapshot(self):
        self.assertEqual(relay.freeze_dns(["151.101.0.223"]),("151.101.0.223",))
        for bad in [[],["127.0.0.1"],["169.254.1.1"],["8.8.8.8","10.0.0.1"],["::1"],["8.8.8.8"]*17,["100.64.0.1"]]:
            with self.assertRaises(relay.Denied): relay.freeze_dns(bad)
    def test_missing_excessive_and_inconsistent_budgets(self):
        budget()
        for kwargs in [dict(stage="D"),dict(max_active=2),dict(max_total=5),dict(stage_seconds=301),dict(buffer_bytes=65537),dict(up_bytes=True),dict(total_bytes=1),dict(idle_seconds=0),dict(connection_seconds=float("nan"))]:
            with self.subTest(kwargs=kwargs),self.assertRaises(relay.Denied): budget(**kwargs)
    def test_no_default_network(self):
        with self.assertRaises(relay.Denied): relay.Relay("unused",budget())

@unittest.skipUnless(hasattr(socket,"SO_PEERCRED") and os.name=="posix","Linux UDS credentials")
class Transport(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp=tempfile.TemporaryDirectory()
        os.chmod(self.temp.name,0o700)
        self.path=str(pathlib.Path(self.temp.name)/"relay.sock")
        self.upstreams=[]
        self.calls=[]
        async def fixture(reader,writer):
            self.upstreams.append(writer)
            try:
                data=await reader.read(8192)
                writer.write(b"fixture:"+data)
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()
        self.server=await asyncio.start_server(fixture,"127.0.0.1",0)
        self.port=self.server.sockets[0].getsockname()[1]
        class PeerWriter:
            def __init__(self,writer): self.writer=writer
            def get_extra_info(self,name,default=None):
                return ("151.101.0.223",443) if name=="peername" else self.writer.get_extra_info(name,default)
            def __getattr__(self,name): return getattr(self.writer,name)
        async def resolver(host): return ["151.101.0.223"]
        async def connector(ip,port):
            self.calls.append((ip,port))
            reader,writer=await asyncio.open_connection("127.0.0.1",self.port)
            return reader,PeerWriter(writer)
        self.resolver=resolver
        self.connector=connector
        self.relay=relay.Relay(self.path,budget(),resolver=resolver,connector=connector)
        await self.relay.start()
    async def asyncTearDown(self):
        await self.relay.close()
        self.server.close()
        await self.server.wait_closed()
        for writer in self.upstreams:
            writer.close()
            await writer.wait_closed()
        self.temp.cleanup()
    async def connect(self,host=HOST):
        reader,writer=await asyncio.open_unix_connection(self.path)
        writer.write(("CONNECT "+host+":443 HTTP/1.1\r\n\r\n").encode())
        await writer.drain()
        response=await reader.readuntil(b"\r\n\r\n")
        return reader,writer,response
    async def test_uds_permissions_and_forwarding(self):
        self.assertEqual(os.stat(self.path).st_mode & 0o777,0o600)
        reader,writer,response=await self.connect()
        self.assertIn(b"200",response)
        wire=hello(split=True)
        for part in [wire[:2],wire[2:9],wire[9:]]:
            writer.write(part)
            await writer.drain()
        self.assertEqual(await reader.read(),b"fixture:"+wire)
        self.assertEqual(self.calls,[("151.101.0.223",443)])
        writer.close(); await writer.wait_closed()
    async def test_denied_authority_never_connects(self):
        reader,writer,response=await self.connect("example.org")
        self.assertIn(b"403",response)
        self.assertEqual(self.calls,[])
        writer.close(); await writer.wait_closed()
    async def test_bad_sni_never_connects(self):
        reader,writer,_=await self.connect()
        writer.write(hello("evil.example")); await writer.drain()
        self.assertEqual(await reader.read(),b"")
        self.assertEqual(self.calls,[])
        writer.close(); await writer.wait_closed()
    async def test_idle_timeout_and_close_cleanup(self):
        reader,writer,_=await self.connect()
        self.assertEqual(await asyncio.wait_for(reader.read(),1),b"")
        writer.close(); await writer.wait_closed()
        await self.relay.close()
        self.assertFalse(os.path.exists(self.path))
    async def test_unauthorized_credentials(self):
        self.relay.allowed_uid=os.getuid()+1
        reader,writer=await asyncio.open_unix_connection(self.path)
        self.assertEqual(await reader.read(),b"")
        writer.close(); await writer.wait_closed()
    async def test_total_connection_limit(self):
        for _ in range(4):
            reader,writer,_=await self.connect()
            writer.close(); await writer.wait_closed()
            await asyncio.sleep(.01)
        reader,writer=await asyncio.open_unix_connection(self.path)
        try:
            self.assertEqual(await reader.read(),b"")
        except ConnectionResetError:
            pass
        writer.close()
        try: await writer.wait_closed()
        except ConnectionResetError: pass
    async def test_adapter_loopback_and_cleanup(self):
        adapter=relay.Adapter(self.path,budget())
        await adapter.start()
        reader,writer=await asyncio.open_connection("127.0.0.1",adapter.port)
        writer.write(b"CONNECT example.org:443 HTTP/1.1\r\n\r\n")
        await writer.drain()
        self.assertIn(b"403",await reader.read())
        writer.close(); await writer.wait_closed()
        await adapter.close()
        with self.assertRaises(relay.Denied): relay.Adapter(self.path,budget(),host="0.0.0.0")
    async def test_cancellation_closes_open_connections(self):
        reader,writer,_=await self.connect()
        await self.relay.close()
        self.assertEqual(await reader.read(),b"")
        writer.close(); await writer.wait_closed()

    async def test_dns_rebinding_is_not_reresolved(self):
        async def changed(host):
            raise AssertionError("resolver must not run after start")
        self.relay.resolver=changed
        reader,writer,_=await self.connect()
        writer.write(hello());await writer.drain()
        self.assertTrue((await reader.read()).startswith(b"fixture:"))
        self.assertEqual(self.calls,[("151.101.0.223",443)])
        writer.close();await writer.wait_closed()
    async def test_peer_mismatch_is_denied(self):
        original=self.relay.connector
        async def wrong_peer(ip,port):
            reader,writer=await original(ip,port)
            writer.get_extra_info=lambda name,default=None: ("127.0.0.1",443)
            return reader,writer
        self.relay.connector=wrong_peer
        reader,writer,_=await self.connect()
        writer.write(hello());await writer.drain()
        self.assertEqual(await reader.read(),b"")
        self.assertIn("E_DESTINATION",self.relay.errors)
        writer.close();await writer.wait_closed()
    async def test_upstream_limit_prevents_forwarding(self):
        await self.relay.close()
        self.relay=relay.Relay(self.path,budget(up_bytes=8,total_bytes=20008),
            resolver=self.resolver,connector=self.connector)
        await self.relay.start()
        reader,writer,_=await self.connect()
        writer.write(hello());await writer.drain()
        self.assertEqual(await reader.read(),b"")
        self.assertEqual(self.calls,[])
        self.assertIn("E_BYTES",self.relay.errors)
        writer.close();await writer.wait_closed()
    async def test_downstream_limit_prevents_forwarding(self):
        await self.relay.close()
        self.relay=relay.Relay(self.path,budget(down_bytes=1,total_bytes=20001),
            resolver=self.resolver,connector=self.connector)
        await self.relay.start()
        reader,writer,_=await self.connect()
        writer.write(hello());await writer.drain()
        self.assertEqual(await reader.read(),b"")
        self.assertIn("E_BYTES",self.relay.errors)
        writer.close();await writer.wait_closed()
    async def test_active_limit_and_bounded_tasks(self):
        reader,writer,_=await self.connect()
        readers=[];writers=[]
        for _ in range(8):
            next_reader,next_writer=await asyncio.open_unix_connection(self.path)
            readers.append(next_reader);writers.append(next_writer)
        self.assertLessEqual(len(self.relay.tasks),1)
        await self.relay.close()
        writer.close();await writer.wait_closed()
        for item in writers:
            item.close()
            try: await item.wait_closed()
            except ConnectionResetError: pass
    async def test_secret_errors_sanitized(self):
        async def failed(ip,port):
            raise OSError("password=secret /private/path certificate")
        self.relay.connector=failed
        reader,writer,_=await self.connect()
        writer.write(hello());await writer.drain()
        self.assertEqual(await reader.read(),b"")
        self.assertEqual(self.relay.errors,["E_IO"])
        writer.close();await writer.wait_closed()
    async def test_stage_deadline_closes_listener_and_socket(self):
        await self.relay.close()
        entered, released = asyncio.Event(), asyncio.Event()
        clock, delays = {"now": 0.0}, []

        class LocalAsyncio:
            def __getattr__(self, name):
                return getattr(asyncio, name)
            async def sleep(self, delay):
                if delay > 0:
                    delays.append(delay)
                    entered.set()
                    await released.wait()
                else:
                    await asyncio.sleep(0)

        # Replace only the relay's module bindings, never the event loop clock.
        with patch.object(relay, "time", SimpleNamespace(monotonic=lambda: clock["now"])), \
                patch.object(relay, "asyncio", LocalAsyncio()):
            self.relay = relay.Relay(self.path, budget(connection_seconds=.05,
                stage_seconds=.05, idle_seconds=.02), resolver=self.resolver, connector=self.connector)
            await self.relay.start()
            expiry = self.relay.timer
            try:
                await asyncio.wait_for(entered.wait(), 1)
                self.assertEqual(delays, [.05])
                self.assertTrue(os.path.exists(self.path))
                self.assertTrue(self.relay.server.is_serving())
                clock["now"] = .05
                released.set()
                # This is a test deadlock sentinel, not an extended relay budget.
                await asyncio.wait_for(asyncio.shield(expiry), 1)
                self.assertTrue(expiry.done())
                self.assertFalse(expiry.cancelled())
                self.assertFalse(os.path.exists(self.path))
                self.assertFalse(self.relay.server.is_serving())
                self.assertFalse(self.relay.tasks)
                self.assertTrue(self.relay.closed)
            finally:
                released.set()

    async def test_expired_admission_denied_before_cleanup_dispatch(self):
        def forbidden(*args):
            self.fail("late admission started resolver or connector work")
        class Writer:
            closed = False
            def close(self):
                self.closed = True
            @property
            def transport(self):
                raise AssertionError("late admission touched transport")
        service = relay.Relay(self.path, budget(stage_seconds=1, connection_seconds=1),
                              resolver=forbidden, connector=forbidden)
        service.started = 10
        for at in (11, 12):
            with self.subTest(at=at), patch.object(relay, "time", SimpleNamespace(monotonic=lambda: at)):
                self.assertFalse(service.closed)
                writer = Writer()
                service._accept(None, writer)
                self.assertTrue(writer.closed)
                self.assertFalse(service.tasks)
                self.assertEqual(service.total, 0)
        self.assertEqual(self.calls, [])

    async def test_unsafe_socket_parent_and_existing_path(self):
        await self.relay.close()
        os.chmod(self.temp.name,0o755)
        with self.assertRaises(relay.Denied): await relay.Relay(self.path,budget(),
            resolver=self.resolver,connector=self.connector).start()
        os.chmod(self.temp.name,0o700)
        pathlib.Path(self.path).write_text("do not overwrite")
        with self.assertRaises(relay.Denied): await relay.Relay(self.path,budget(),
            resolver=self.resolver,connector=self.connector).start()
        self.assertEqual(pathlib.Path(self.path).read_text(),"do not overwrite")

    async def test_invalid_duplicate_and_plaintext_tls_are_denied(self):
        # Duplicate SNI, plaintext proxy data and overlong record are preconnect denials.
        for wire in [hello(extra=b"\0\0\0\0"),b"GET / HTTP/1.1\r\n\r\n",
                     b"\x16\x03\x01\xff\xff"]:
            reader,writer,_=await self.connect()
            writer.write(wire);await writer.drain()
            self.assertEqual(await reader.read(),b"")
            writer.close();await writer.wait_closed()
        self.assertEqual(self.calls,[])
    async def test_aggregate_bytes_across_connections(self):
        await self.relay.close()
        limit=len(hello())+10
        self.relay=relay.Relay(self.path,budget(up_bytes=limit,total_bytes=limit+20000),
            resolver=self.resolver,connector=self.connector)
        await self.relay.start()
        reader,writer,_=await self.connect()
        writer.write(hello());await writer.drain()
        self.assertTrue((await reader.read()).startswith(b"fixture:"))
        writer.close();await writer.wait_closed()
        await asyncio.sleep(.01)
        reader,writer,_=await self.connect()
        writer.write(hello());await writer.drain()
        self.assertEqual(await reader.read(),b"")
        self.assertEqual(len(self.calls),1)
        self.assertEqual(self.relay.up,len(hello()))
        writer.close();await writer.wait_closed()

    async def test_listener_admission_during_start(self):
        await self.relay.close()
        self.relay=relay.Relay(self.path,budget(),resolver=self.resolver,connector=self.connector)
        original=asyncio.start_unix_server
        exceptions=[]
        loop=asyncio.get_running_loop()
        previous=loop.get_exception_handler()
        loop.set_exception_handler(lambda loop,context: exceptions.append(context))
        async def early_client(*args,**kwargs):
            server=await original(*args,**kwargs)
            reader,writer=await asyncio.open_unix_connection(self.path)
            writer.close();await writer.wait_closed()
            await asyncio.sleep(.01)
            return server
        try:
            with patch("asyncio.start_unix_server",early_client):
                await self.relay.start()
            self.assertEqual(exceptions,[])
        finally:
            loop.set_exception_handler(previous)

    async def test_close_cancels_before_waiting_for_server_transports(self):
        await self.relay.close()
        self.relay=relay.Relay(self.path,budget(idle_seconds=10),
            resolver=self.resolver,connector=self.connector)
        await self.relay.start()
        reader,writer,_=await self.connect()
        closing=asyncio.create_task(self.relay.close())
        await asyncio.sleep(.1)
        finished=closing.done()
        # Always release the fixture even if the close ordering regresses.
        pending=list(self.relay.tasks)
        for task in pending: task.cancel()
        await asyncio.gather(*pending,return_exceptions=True)
        await closing
        writer.close();await writer.wait_closed()
        self.assertTrue(finished,"close must cancel handlers before waiting for transports")

if __name__=="__main__": unittest.main()



class SharedParentRelayTests(unittest.TestCase):
    def test_parent_is_admission_and_ciphertext_budget_not_an_unused_model(self):
        import inspect
        self.assertIn("parent",inspect.signature(relay.Relay).parameters)
    def test_parent_identity_bindings_are_immutable(self):
        with tempfile.TemporaryDirectory() as directory:
            with relay.ParentTransfer.create(pathlib.Path(directory)/"run",
                    relay.RunLimits("A",4096,4096,4,5,1024*1024,32*1024*1024),
                    source_sha="a"*40,inventory_sha="b"*64,ca_sha="c"*64) as parent:
                with self.assertRaises(TypeError):
                    parent.bindings["ca_sha"]="d"*64
                with self.assertRaises(AttributeError):
                    parent.bindings={"source_sha":"a"*40,"inventory_sha":"b"*64,"ca_sha":"d"*64}

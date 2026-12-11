"""Local fixture helpers: no adapters, registry writes or network traffic."""
import importlib.util
from pathlib import Path
import socket
import struct
import sys
import tempfile
import types
import unittest
from unittest.mock import AsyncMock, patch

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("local_proxy", Path(__file__).with_name("local_proxy.py"))
proxy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proxy)


class FixtureTests(unittest.TestCase):
    def test_application_cli_arguments(self):
        self.assertEqual(proxy.application_arguments("localhost:1080", False, 300),
                         ["localhost:1080", "--ipv6", "--run-seconds", "300"])
        self.assertEqual(proxy.application_arguments("[::1]:1080", True, 600),
                         ["[::1]:1080", "--ipv6", "--run-seconds", "600", "--username", "local-test",
                          "--password-env", "WINTUN_LOCAL_TEST_PASSWORD"])

    def test_application_profile_arguments(self):
        for auth in (False, True):
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "profile with spaces.ini"
                self.assertEqual(proxy.application_arguments("[::1]:1080", auth, 300, path),
                                 ["--config", str(path), "--profile", "local-test"])
                text = path.read_text(encoding="utf-8")
                self.assertIn("[defaults]\nproxy = 127.0.0.1:1\nipv6 = false\nrun-seconds = 1\n", text)
                self.assertIn("[local-test]\nproxy = [::1]:1080\nipv6 = true\nrun-seconds = 300\n", text)
                self.assertEqual("username = local-test" in text, auth)
                self.assertEqual("password-env = WINTUN_LOCAL_TEST_PASSWORD" in text, auth)
                self.assertNotIn("local-password", text)

    def test_credential_aliases(self):
        self.assertEqual(proxy.life.alias_for("127.0.0.1:1234"), "127_0_0_1_1234")
        for username, password, checksum4, checksum6 in (
                ("user", "password", "6E081DCC", "190F2D5A"),
                ("user2", "password", "B5C28F2B", "C2C5BFBD"),
                ("user", "password2", "675158F5", "10566863"),
                ("ab", "c", "DB092C08", "AC0E1C9E"),
                ("a", "bc", "A9D437AD", "DED3073B"),
                ("имя", "пароль", "E4B7A54E", "93B095D8"),
                ("🔑", "🔒", "2CC6110C", "5BC1219A"),
                ("user", "", "3E6ECFB7", "4969FF21"),
                ("", "password", "AA242B58", "DD231BCE"),
                ("u" * 255, "p" * 255, "621FC746", "1518F7D0"),
                ("local-test", "local-password", "56551713", "21522785")):
            for ipv6, checksum in ((False, checksum4), (True, checksum6)):
                self.assertEqual(proxy.life.alias_for("127.0.0.1:1234", username, password, ipv6),
                                 "127_0_0_1_1234_" + checksum)
        self.assertEqual(proxy.life.alias_for("socks5://[fe80::1%12]:01080", "user", "password"),
                         "fe80__1_12_1080_6E081DCC")
        self.assertEqual(proxy.life.alias_for("я.example:1080", "user", "password"),
                         "___example_1080_6E081DCC")
        self.assertEqual(proxy.life.alias_for("a" * 150 + ":65535", "user", "password"),
                         "a" * 100 + "_65535_6E081DCC")

    def test_case_insensitive_aliases(self):
        for endpoint in ("Proxy-Name.EXAMPLE:01080", "socks5://proxy-name.example:1080"):
            self.assertEqual(proxy.life.alias_for(endpoint), "proxy-name_example_1080")
            self.assertEqual(proxy.life.alias_for(endpoint, "user", "password"),
                             "proxy-name_example_1080_6E081DCC")
        self.assertEqual(proxy.life.alias_for("socks5://[FE80::ABCD%12]:1080"),
                         "fe80__abcd_12_1080")
        self.assertEqual(proxy.life.alias_for("Я.Example:1080"), "___example_1080")
        self.assertEqual(proxy.life.alias_for("A" * 150 + ":65535", "user", "password"),
                         "a" * 100 + "_65535_6E081DCC")
        self.assertNotEqual(proxy.life.alias_for("proxy.example:1080", "User", "password"),
                            proxy.life.alias_for("proxy.example:1080", "user", "password"))

    def test_ipv6_aliases(self):
        for endpoint, base in (
                ("127.0.0.1:1234", "127_0_0_1_1234"),
                ("socks5://[FE80::ABCD%12]:01080", "fe80__abcd_12_1080"),
                ("Proxy-Name.EXAMPLE:01080", "proxy-name_example_1080"),
                ("Я.Example:1080", "___example_1080"),
                ("A" * 150 + ":65535", "a" * 100 + "_65535")):
            self.assertEqual(proxy.life.alias_for(endpoint, ipv6=False), base)
            self.assertEqual(proxy.life.alias_for(endpoint, ipv6=True), base + "_8846E984")
            self.assertEqual(proxy.life.alias_for(endpoint, "user", "password", ipv6=True), base + "_190F2D5A")
            self.assertNotEqual(proxy.life.alias_for(endpoint, "User", "password", ipv6=True), base + "_190F2D5A")

    def test_loopback_proxy_transport(self):
        for host, family in (("127.0.0.1", socket.AF_INET), ("::1", socket.AF_INET6)):
            fixture = proxy.LocalSocks(proxy_host=host)
            server = types.SimpleNamespace(sockets=[types.SimpleNamespace(getsockname=lambda: (host, 12345))])
            with patch.object(proxy.asyncio, "start_server", new_callable=AsyncMock, return_value=server) as start:
                proxy.asyncio.run(fixture.start())
            start.assert_awaited_once_with(fixture.handle, host, 0, family=family)
            self.assertEqual(fixture.port, 12345)
            self.assertEqual(fixture.family, family)
            self.assertFalse(fixture.thread.is_alive())

    def test_payload_and_round_identity(self):
        class Client:
            family = socket.AF_INET
            def __init__(self):
                self.messages = []
            def send(self, data):
                self.messages.append(data)
                return len(data)
            def recv(self, _):
                return self.messages[-1]
        for size in (4, 64, 512, 1400, 3016, 9016, 65485):
            clients = [Client(), Client()]
            proxy.udp_rounds(clients, 3, size)
            for client in clients:
                self.assertEqual([len(data) for data in client.messages], [size] * 3)
                self.assertEqual([struct.unpack("!I", data[:4])[0] for data in client.messages], [0, 1, 2])

    def test_timeout_has_source_identity(self):
        class Client:
            family = socket.AF_INET6
            def send(self, data):
                return len(data)
            def recv(self, _):
                raise TimeoutError("test timeout")
            def getsockname(self):
                return ("2001:db8::1", 12345, 0, 0)
        with self.assertRaisesRegex(RuntimeError, "payload=64, round=0, flow=0, family=AF_INET6, source="):
            proxy.udp_rounds([Client()], 1, 64)

    def test_local_reflector_validation_and_diagnostics(self):
        class Transport:
            def __init__(self):
                self.sent = []
            def sendto(self, data, peer):
                self.sent.append((data, peer))
        control = types.SimpleNamespace(close=lambda: None)
        diagnostic = {}
        reflector = proxy.Reflector(control, diagnostic)
        transport = Transport()
        reflector.connection_made(transport)
        peer = ("127.0.0.1", 32123)
        header = b"\0\0\0\1" + socket.inet_aton(proxy.TARGETS[socket.AF_INET]) + struct.pack("!H", proxy.PORT)
        packet = header + struct.pack("!I", 17) + b"payload"
        reflector.datagram_received(packet, peer)
        self.assertEqual(transport.sent, [(packet, peer)])
        self.assertEqual(diagnostic["received"], 1)
        self.assertEqual(diagnostic["sent"], 1)
        self.assertEqual(diagnostic["last_payload_size"], 11)
        self.assertEqual(diagnostic["peer"], peer)
        for rejected in (b"", b"\0\0\1" + packet[3:], packet[:4] + socket.inet_aton("127.0.0.1") + packet[8:]):
            reflector.datagram_received(rejected, peer)
        self.assertEqual(diagnostic["received"], 1)
        self.assertEqual(len(transport.sent), 1)
        reflector.error_received(OSError("test error"))
        reflector.connection_lost(None)
        self.assertTrue(diagnostic["closed"])
        self.assertEqual(len(diagnostic["errors"]), 1)

    def test_wpr_existing_recording_is_not_stopped(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(proxy.life, "ARTIFACTS", Path(directory)), patch.object(proxy.uuid, "uuid4", return_value=types.SimpleNamespace(hex="test")):
            with patch.object(proxy.subprocess, "run", return_value=types.SimpleNamespace(returncode=1, stdout=b"busy", stderr=b"")) as run:
                with self.assertRaisesRegex(RuntimeError, "existing WPR session"):
                    with proxy.CpuProfile():
                        self.fail("recording should not start")
                self.assertEqual(run.call_count, 1)
                self.assertEqual(run.call_args.args[0], ["wpr.exe", "-start", str(Path(proxy.__file__).with_name("udp_cpu.wprp")) + "!UdpCpu", "-filemode", "-instancename", "LocalUdpCpu-test"])

    def test_wpr_saves_trace_after_workload_failure(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(proxy.life, "ARTIFACTS", Path(directory)), patch.object(proxy.uuid, "uuid4", return_value=types.SimpleNamespace(hex="test")):
            with patch.object(proxy.subprocess, "run", return_value=types.SimpleNamespace(returncode=0, stdout=b"ok", stderr=b"")) as run:
                with self.assertRaisesRegex(ValueError, "workload failure"):
                    with proxy.CpuProfile():
                        raise ValueError("workload failure")
                self.assertEqual(run.call_count, 2)
                self.assertEqual(run.call_args.args[0], ["wpr.exe", "-stop", str(Path(directory) / "cpu.etl"), "-skipPdbGen", "-instancename", "LocalUdpCpu-test"])


if __name__ == "__main__":
    unittest.main()

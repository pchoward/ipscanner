"""Offline tests: run with  python -m unittest discover -s tests -v"""
import http.server
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from netscan import core, discovery  # noqa: E402
from netscan.core import HostResult, parse_ports, parse_targets, tcp_scan  # noqa: E402
from netscan.devices import DeviceDB, device_key  # noqa: E402


class ParsingTests(unittest.TestCase):
    def test_targets(self):
        self.assertEqual(parse_targets("10.0.0.1-3"), ["10.0.0.1", "10.0.0.2", "10.0.0.3"])
        self.assertEqual(len(parse_targets("192.168.1.0/24")), 254)
        self.assertEqual(parse_targets("10.0.0.254-10.0.1.1"),
                         ["10.0.0.254", "10.0.0.255", "10.0.1.0", "10.0.1.1"])
        with self.assertRaises(ValueError):
            parse_targets("10.0.0.0/8")

    def test_ports(self):
        self.assertEqual(parse_ports("22, 80,8000-8002"), [22, 80, 8000, 8001, 8002])
        with self.assertRaises(ValueError):
            parse_ports("70000")

    def test_mac_and_vendor(self):
        self.assertEqual(core.normalize_mac("a-b-c-d-e-f"), "0A:0B:0C:0D:0E:0F")
        self.assertEqual(core.normalize_mac("aabb.ccdd.eeff"), "AA:BB:CC:DD:EE:FF")
        self.assertIn("randomized", core.vendor_for("DA:00:00:00:00:01"))


class BannerTests(unittest.TestCase):
    def test_banners(self):
        p = discovery.parse_banner
        self.assertEqual(p(22, b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"), "OpenSSH 9.6p1 Ubuntu")
        self.assertEqual(p(22, b"SSH-2.0-OpenSSH_for_Windows_8.1\r\n"), "OpenSSH for Windows 8.1")
        self.assertEqual(p(22, b"SSH-2.0-dropbear_2022.83\r\n"), "dropbear 2022.83")
        self.assertEqual(p(3306, b"\x4a\x00\x00\x00\x0a8.0.36-0ubuntu0.22.04.1\x00x"), "MySQL 8.0.36")
        self.assertEqual(p(3306, b"\x4a\x00\x00\x00\x0a5.5.5-10.11.6-MariaDB-0+deb12u1\x00"),
                         "MariaDB 10.11.6")
        self.assertEqual(p(5900, b"RFB 003.008\n"), "VNC (RFB 3.8)")
        self.assertEqual(p(21, b"220 (vsFTPd 3.0.5)\r\n"), "(vsFTPd 3.0.5)")
        self.assertEqual(p(23, b"\xff\xfb\x01"), "")

    def test_grab_banner_live(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def serve():
            conn, _ = srv.accept()
            conn.sendall(b"SSH-2.0-OpenSSH_9.0 Debian-1\r\n")
            time.sleep(0.2)
            conn.close()
        threading.Thread(target=serve, daemon=True).start()
        self.assertEqual(discovery.grab_banner("127.0.0.1", port, 2), "OpenSSH 9.0 Debian")
        srv.close()


class SnmpTests(unittest.TestCase):
    def test_round_trip(self):
        oids = ["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.3.0"]
        req = discovery.snmp_request("public", oids, 4242)
        self.assertEqual(req[0], 0x30)
        # Build a GetResponse the way an agent would.
        t, i, o = discovery._tlv, discovery._ber_int, discovery._ber_oid
        vbs = (t(0x30, o(oids[0]) + t(0x04, b"Linux nas 5.10 x86_64"))
               + t(0x30, o(oids[1]) + t(0x04, b"nas"))
               + t(0x30, o(oids[2]) + t(0x43, (8640000).to_bytes(4, "big"))))
        pdu = t(0xA2, i(4242) + i(0) + i(0) + t(0x30, vbs))
        resp = t(0x30, i(0) + t(0x04, b"public") + pdu)
        values = discovery.parse_snmp_response(resp, oids)
        self.assertEqual(values[oids[0]], "Linux nas 5.10 x86_64")
        self.assertEqual(values[oids[1]], "nas")
        self.assertEqual(values[oids[2]], 8640000)

    def test_long_lengths(self):
        long_text = b"x" * 300  # needs a multi-byte BER length
        t = discovery._tlv
        tag, value, end = discovery._ber_read(t(0x04, long_text), 0)
        self.assertEqual((tag, value, end), (0x04, long_text, 304))


class UpnpTests(unittest.TestCase):
    XML = b"""<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><device>
<deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
<friendlyName>Living Room TV</friendlyName><manufacturer>VIZIO</manufacturer>
<modelName>M55Q7-J01</modelName><modelNumber>M55Q7-J01</modelNumber>
<deviceList><device><friendlyName>nested</friendlyName></device></deviceList>
</device></root>"""

    def test_description(self):
        xml = self.XML

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/xml")
                self.end_headers()
                self.wfile.write(xml)

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            info = discovery.fetch_upnp_description(f"http://127.0.0.1:{srv.server_port}/d.xml")
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual(info.friendly_name, "Living Room TV")
        self.assertEqual(info.model, "M55Q7-J01")
        self.assertEqual(info.device_type, "MediaRenderer")
        self.assertEqual(info.summary, "Living Room TV (M55Q7-J01)")

    def test_refuses_hostnames(self):
        self.assertEqual(discovery.fetch_upnp_description("http://example.com/x.xml").friendly_name, "")


class HostResultTests(unittest.TestCase):
    def test_os_guess(self):
        self.assertEqual(HostResult("x", snmp_descr="Cisco IOS Software",
                                    services={22: "OpenSSH 9.6p1 Ubuntu"}).os_guess, "Cisco IOS")
        self.assertEqual(HostResult("x", services={22: "OpenSSH for Windows 8.1"}).os_guess, "Windows")
        self.assertEqual(HostResult("x", ttl=128, open_ports=[445]).os_guess, "Windows")
        self.assertEqual(HostResult("x", open_ports=[62078]).os_guess, "Apple iOS")

    def test_names(self):
        r = HostResult("x", mdns="tv.local", upnp_name="Living Room TV", upnp_model="M55")
        self.assertEqual(r.name, "tv.local")
        self.assertEqual(r.device, "Living Room TV (M55)")
        r.label = "Big TV"
        self.assertEqual(r.name, "Big TV")
        self.assertEqual(r.auto_name, "tv.local")

    def test_ports_text(self):
        r = HostResult("x", open_ports=[443, 22], services={22: "OpenSSH 9.6"})
        self.assertEqual(r.ports_text, "22/SSH (OpenSSH 9.6), 443/HTTPS")


class DeviceDBTests(unittest.TestCase):
    def test_history(self):
        with tempfile.TemporaryDirectory() as d:
            db = DeviceDB(os.path.join(d, "devices.db"))
            a = HostResult("10.0.0.2", alive=True, mac="AA:BB:CC:00:00:01", mdns="pc.local")
            start = time.time()
            db.record(a, start, baseline=True)
            self.assertFalse(a.is_new)                 # first scan is the baseline
            db.set_label(device_key(a), "Office PC", "desk")
            b = HostResult("10.0.0.3", alive=True, mac="AA:BB:CC:00:00:02")
            again = HostResult("10.0.0.9", alive=True, mac="AA:BB:CC:00:00:01")
            start2 = time.time()
            db.record(b, start2)
            db.record(again, start2)
            self.assertTrue(b.is_new)
            self.assertFalse(again.is_new)
            self.assertEqual(again.name, "Office PC")   # label follows the MAC to a new IP
            self.assertEqual(db.get(device_key(again)).last_ip, "10.0.0.9")
            db.forget(device_key(b))
            self.assertEqual(db.count(), 1)
            db.close()


class NetworkTests(unittest.TestCase):
    def test_tcp_scan(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        open_port = srv.getsockname()[1]
        tmp = socket.socket()
        tmp.bind(("127.0.0.1", 0))
        closed_port = tmp.getsockname()[1]
        tmp.close()
        timing = {}
        # Windows retries a refused connection for ~2 s before reporting it.
        states = tcp_scan("127.0.0.1", [open_port, closed_port], 5.0, timing)
        srv.close()
        self.assertEqual(states.get(open_port), "open")
        self.assertEqual(states.get(closed_port), "closed")
        self.assertIn("first_ms", timing)

    def test_ping_retried_after_arp(self):
        """A device that answers ARP but loses the first ping gets pinged again."""
        calls = []

        def fake_ping(ip, timeout_ms=1000):
            calls.append(ip)
            return (False, None, None) if len(calls) == 1 else (True, 4.0, 64)

        saved = core.ping, core.tcp_scan, core.arp_lookup
        core.ping, core.tcp_scan = fake_ping, lambda *a, **k: {}
        core.arp_lookup = lambda ip: "AA:BB:CC:DD:EE:01"
        try:
            opts = core.ScanOptions(netbios=False, resolve_names=False, mdns=False, snmp=False,
                                    http_titles=False, banners=False, upnp=False,
                                    arp_requests=False)
            r = core.Scanner(["10.0.0.5"], opts).scan_host("10.0.0.5")
        finally:
            core.ping, core.tcp_scan, core.arp_lookup = saved
        self.assertEqual(len(calls), 2)
        self.assertEqual((r.alive, r.rtt_ms, r.ttl, r.method), (True, 4.0, 64, "ICMP"))

    @unittest.skipUnless(discovery.send_arp_available(), "Windows only")
    def test_send_arp(self):
        # Asking for our own address must return our own MAC.
        mac = discovery.send_arp(core.primary_ip())
        print(f"\nSendARP({core.primary_ip()}) -> {mac!r}")
        self.assertRegex(mac, r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$")


if __name__ == "__main__":
    unittest.main()

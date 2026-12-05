"""Scanning engine for NetScan.

Pure standard library, works on Windows, macOS and Linux.
Discovers hosts with ICMP ping (via the system ``ping`` command, so no root
needed), TCP connect probes and the ARP cache, then enriches live hosts with
reverse DNS, NetBIOS names, MAC address, vendor, open ports and web page titles.
"""
from __future__ import annotations

import concurrent.futures as cf
import csv
import errno
import html
import http.client
import io
import ipaddress
import json
import math
import os
import re
import selectors
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Iterable

from .discovery import (NO_BANNER_PORTS, grab_banner, send_arp, send_arp_available,
                        snmp_query, upnp_discover)

IS_WIN = sys.platform.startswith("win")
IS_MAC = sys.platform == "darwin"

DATA_DIR = Path.home() / ".netscan"
OUI_CACHE = DATA_DIR / "oui.csv"
OUI_URLS = (
    "https://standards-oui.ieee.org/oui/oui.csv",
    "https://www.wireshark.org/download/automated/data/manuf",
)

# Ports probed on every host to decide whether it is alive (a "connection
# refused" answer also proves the host exists).
PROBE_PORTS = [80, 443, 22, 445, 139, 3389, 8080, 5353, 62078]
DEFAULT_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
                 3306, 3389, 5900, 8080, 8443, 9100]

SERVICE_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 135: "RPC", 139: "NetBIOS", 143: "IMAP", 161: "SNMP",
    443: "HTTPS", 445: "SMB", 548: "AFP", 554: "RTSP", 631: "IPP",
    1433: "MSSQL", 1883: "MQTT", 3306: "MySQL", 3389: "RDP", 5000: "UPnP",
    5353: "mDNS", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    8000: "HTTP-alt", 8080: "HTTP-alt", 8443: "HTTPS-alt", 9100: "Printer",
    62078: "iPhone-sync",
}
HTTP_PORTS = {80: "http", 8080: "http", 8000: "http", 443: "https", 8443: "https"}

_REFUSED = {errno.ECONNREFUSED, getattr(errno, "WSAECONNREFUSED", 10061), 10061, 111, 61}
_IN_PROGRESS = {errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EAGAIN, errno.EALREADY,
                getattr(errno, "WSAEWOULDBLOCK", 10035), 10035}
_NO_WINDOW = 0x08000000 if IS_WIN else 0  # CREATE_NO_WINDOW


def raise_fd_limit(target: int = 8192) -> None:
    """Many parallel sockets need more file descriptors than macOS/Linux allow by default."""
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        want = min(target, hard) if hard != resource.RLIM_INFINITY else target
        if soft < want:
            resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
    except Exception:
        pass


# --------------------------------------------------------------------------
# Results
# --------------------------------------------------------------------------
_OS_WORDS = (("ubuntu", "Linux (Ubuntu)"), ("raspbian", "Linux (Raspberry Pi OS)"),
             ("debian", "Linux (Debian)"), ("fedora", "Linux (Fedora)"),
             ("synology", "Linux (Synology)"), ("freebsd", "FreeBSD"),
             ("cisco ios", "Cisco IOS"), ("routeros", "MikroTik RouterOS"),
             ("darwin", "macOS"), ("mac os", "macOS"))


@dataclass
class HostResult:
    ip: str
    alive: bool = False
    method: str = ""            # ICMP / TCP / ARP / UPnP
    rtt_ms: float | None = None
    ttl: int | None = None
    hostname: str = ""
    mdns: str = ""
    netbios: str = ""
    workgroup: str = ""
    mac: str = ""
    vendor: str = ""
    open_ports: list[int] = field(default_factory=list)
    services: dict[int, str] = field(default_factory=dict)   # port -> banner / server
    http_title: str = ""
    upnp_name: str = ""
    upnp_model: str = ""
    upnp_manufacturer: str = ""
    upnp_type: str = ""
    upnp_server: str = ""
    snmp_name: str = ""
    snmp_descr: str = ""
    snmp_location: str = ""
    snmp_uptime: str = ""
    # filled in from the device history (devices.py)
    label: str = ""
    notes: str = ""
    first_seen: float | None = None
    is_new: bool = False

    @property
    def auto_name(self) -> str:
        """Best name discovered on the network."""
        return (self.hostname or self.mdns or self.netbios or self.upnp_name
                or self.snmp_name)

    @property
    def name(self) -> str:
        return self.label or self.auto_name

    @property
    def device(self) -> str:
        """What the device says it is (UPnP model, SNMP description)."""
        if self.upnp_name or self.upnp_model:
            name, model = self.upnp_name, self.upnp_model
            if name and model and model.lower() not in name.lower():
                return f"{name} ({model})"
            return name or model
        if self.snmp_descr:
            return self.snmp_descr[:100]
        return ""

    @property
    def os_guess(self) -> str:
        ports = set(self.open_ports)
        # Most reliable first: the device's own SNMP description, then UPnP, then banners.
        sources = [self.snmp_descr, self.upnp_server, " ".join(self.services.values())]
        for text in (t.lower() for t in sources if t):
            if "windows" in text or "microsoft" in text:
                return "Windows"
            for word, label in _OS_WORDS:
                if word in text:
                    return label
        evidence = " ".join(sources).lower()
        if ports & {445, 135, 3389} or self.netbios:
            if self.ttl is None or 65 <= self.ttl <= 128:
                return "Windows"
        if 62078 in ports:
            return "Apple iOS"
        if 548 in ports:
            return "macOS"
        if 9100 in ports or 631 in ports:
            return "Printer"
        if "linux" in evidence:
            return "Linux"
        if self.ttl is None:
            return ""
        if self.ttl <= 64:
            return "Linux/Unix/macOS"
        if self.ttl <= 128:
            return "Windows"
        return "Network device"

    @property
    def ports_text(self) -> str:
        out = []
        for p in sorted(self.open_ports):
            text = f"{p}/{SERVICE_NAMES[p]}" if p in SERVICE_NAMES else str(p)
            if self.services.get(p):
                text += f" ({self.services[p]})"
            out.append(text)
        return ", ".join(out)

    def merge_upnp(self, info) -> None:
        self.upnp_name = info.friendly_name
        self.upnp_model = info.model
        self.upnp_manufacturer = info.manufacturer
        self.upnp_type = info.device_type
        self.upnp_server = info.server

    def to_dict(self) -> dict:
        d = asdict(self)
        d["services"] = {str(k): v for k, v in self.services.items()}
        d["name"] = self.name
        d["device"] = self.device
        d["os_guess"] = self.os_guess
        return d


# --------------------------------------------------------------------------
# Target parsing / local network detection
# --------------------------------------------------------------------------
MAX_TARGETS = 1 << 17


def parse_targets(text: str) -> list[str]:
    """Parse '192.168.1.0/24, 10.0.0.1-50, 10.0.1.5-10.0.1.9, host.lan' into IPs."""
    out: list[str] = []
    seen: set[str] = set()

    def add(ip: str) -> None:
        if ip not in seen:
            seen.add(ip)
            out.append(ip)
            if len(out) > MAX_TARGETS:
                raise ValueError(f"Range too large (max {MAX_TARGETS} addresses)")

    for token in re.split(r"[,\s;]+", text.strip()):
        if not token:
            continue
        if "/" in token:
            net = ipaddress.ip_network(token, strict=False)
            if net.num_addresses > MAX_TARGETS:
                raise ValueError(f"{token} is too large (max {MAX_TARGETS} addresses)")
            hosts = list(net.hosts()) if net.num_addresses > 2 else list(net)
            for ip in hosts:
                add(str(ip))
        elif "-" in token:
            start_s, end_s = token.split("-", 1)
            start = ipaddress.IPv4Address(start_s)
            if "." in end_s:
                end = ipaddress.IPv4Address(end_s)
            else:  # 192.168.1.10-50 -> last octet
                end = ipaddress.IPv4Address(start_s.rsplit(".", 1)[0] + "." + end_s)
            if int(end) < int(start):
                start, end = end, start
            if int(end) - int(start) >= MAX_TARGETS:
                raise ValueError(f"{token} is too large")
            for n in range(int(start), int(end) + 1):
                add(str(ipaddress.IPv4Address(n)))
        else:
            try:
                add(str(ipaddress.IPv4Address(token)))
            except ValueError:
                add(socket.gethostbyname(token))  # hostname
    return out


def parse_ports(text: str) -> list[int]:
    """Parse '22,80,8000-8100' into a sorted port list."""
    ports: set[int] = set()
    for token in re.split(r"[,\s;]+", text.strip()):
        if not token:
            continue
        if "-" in token:
            a, b = (int(x) for x in token.split("-", 1))
            ports.update(range(min(a, b), max(a, b) + 1))
        else:
            ports.add(int(token))
    bad = [p for p in ports if not 0 < p < 65536]
    if bad:
        raise ValueError(f"Invalid port(s): {bad[:5]}")
    return sorted(ports)


def primary_ip() -> str:
    """IP of the interface used for the default route (no packets are sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def _run(cmd: list[str], timeout: float = 5) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=timeout,
                             creationflags=_NO_WINDOW)
        return out.stdout.decode(errors="ignore")
    except (OSError, subprocess.SubprocessError):
        return ""


def local_networks() -> list[ipaddress.IPv4Network]:
    """Best-effort list of directly attached IPv4 networks, primary first."""
    nets: list[ipaddress.IPv4Network] = []
    if IS_WIN:
        text = _run(["ipconfig"])
        ips = re.findall(r"IPv4[^:]*:\s*([\d.]+)", text)
        masks = re.findall(r"Subnet Mask[^:]*:\s*([\d.]+)", text)
        pairs = zip(ips, masks)
    else:
        text = _run(["ip", "-o", "-4", "addr", "show"])
        pairs = [(a, p) for a, p in re.findall(r"inet ([\d.]+)/(\d+)", text)]
        if not pairs:
            text = _run(["ifconfig"])
            pairs = []
            for a, m in re.findall(r"inet (?:addr:)?([\d.]+).*?(?:netmask|Mask:)\s*(0x[0-9a-f]+|[\d.]+)", text):
                if m.startswith("0x"):
                    m = str(ipaddress.IPv4Address(int(m, 16)))
                pairs.append((a, m))
    for addr, mask in pairs:
        try:
            iface = ipaddress.IPv4Interface(f"{addr}/{mask}")
        except ValueError:
            continue
        if iface.ip.is_loopback or iface.ip.is_link_local:
            continue
        net = iface.network
        if net.prefixlen < 16:  # don't suggest scanning millions of hosts
            net = ipaddress.IPv4Interface(f"{addr}/24").network
        if net not in nets:
            nets.append(net)
    pip = primary_ip()
    if pip != "127.0.0.1":
        primary = next((n for n in nets if ipaddress.IPv4Address(pip) in n), None)
        if primary is None:
            primary = ipaddress.IPv4Interface(f"{pip}/24").network
        else:
            nets.remove(primary)
        nets.insert(0, primary)
    return nets


def default_range() -> str:
    nets = local_networks()
    return str(nets[0]) if nets else "192.168.1.0/24"


# --------------------------------------------------------------------------
# Probes
# --------------------------------------------------------------------------
_PING_RE_TIME = re.compile(r"time[=<]\s*([\d.,]+)\s*ms", re.I)
_PING_RE_TTL = re.compile(r"ttl[=:]\s*(\d+)", re.I)
_ping_available: bool | None = None


def ping(ip: str, timeout_ms: int = 1000) -> tuple[bool, float | None, int | None]:
    """ICMP echo via the OS ping command. Returns (alive, rtt_ms, ttl)."""
    global _ping_available
    if _ping_available is False:
        return False, None, None
    if IS_WIN:
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    elif IS_MAC:
        cmd = ["ping", "-c", "1", "-W", str(timeout_ms), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, math.ceil(timeout_ms / 1000))), ip]
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout_ms / 1000 + 3,
                              creationflags=_NO_WINDOW)
    except FileNotFoundError:
        _ping_available = False
        return False, None, None
    except (OSError, subprocess.SubprocessError):
        return False, None, None
    _ping_available = True
    out = proc.stdout.decode(errors="ignore")
    ttl_m = _PING_RE_TTL.search(out)
    # Windows returns 0 for "Destination host unreachable", so require a TTL.
    if proc.returncode != 0 or not ttl_m:
        return False, None, None
    t = _PING_RE_TIME.search(out)
    rtt = float(t.group(1).replace(",", ".")) if t else 0.5  # "time<1ms"
    return True, rtt, int(ttl_m.group(1))


def tcp_scan(ip: str, ports: Iterable[int], timeout: float = 1.0,
             timing: dict | None = None) -> dict[int, str]:
    """Connect to many ports at once (non-blocking). Returns {port: 'open'|'closed'}.

    Ports that time out / are filtered are left out. If ``timing`` is given,
    timing['first_ms'] is set to the delay until the host's first reply.
    """
    result: dict[int, str] = {}
    t0 = time.perf_counter()

    def mark() -> None:
        if timing is not None and "first_ms" not in timing and result:
            timing["first_ms"] = round((time.perf_counter() - t0) * 1000, 1)

    sel = selectors.DefaultSelector()
    pending = 0
    try:
        for port in ports:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            except OSError:  # out of file descriptors; be graceful
                break
            s.setblocking(False)
            err = s.connect_ex((ip, port))
            if err == 0:
                result[port] = "open"
                s.close()
                mark()
            elif err in _IN_PROGRESS:
                sel.register(s, selectors.EVENT_WRITE, port)
                pending += 1
            else:
                if err in _REFUSED:
                    result[port] = "closed"
                    mark()
                s.close()
        deadline = time.monotonic() + timeout
        while pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            for key, _ in sel.select(remaining):
                s, port = key.fileobj, key.data
                err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if err == 0:
                    result[port] = "open"
                elif err in _REFUSED:
                    result[port] = "closed"
                mark()
                sel.unregister(s)
                s.close()
                pending -= 1
    finally:
        for key in list(sel.get_map().values()):
            key.fileobj.close()
        sel.close()
    return result


def normalize_mac(mac: str) -> str:
    parts = re.split(r"[:\-.]", mac.strip())
    if len(parts) == 3:  # cisco style aabb.ccdd.eeff
        joined = "".join(parts)
        parts = [joined[i:i + 2] for i in range(0, 12, 2)]
    return ":".join(p.zfill(2) for p in parts).upper()


def arp_lookup(ip: str) -> str:
    """MAC address of ip from the OS ARP/neighbour cache, '' if unknown."""
    mac = ""
    if sys.platform.startswith("linux") and os.path.exists("/proc/net/arp"):
        try:
            with open("/proc/net/arp") as f:
                for line in f.readlines()[1:]:
                    cols = line.split()
                    if len(cols) >= 4 and cols[0] == ip and cols[2] != "0x0":
                        mac = cols[3]
                        break
        except OSError:
            pass
    else:
        text = _run(["arp", "-a", ip] if IS_WIN else ["arp", "-n", ip], timeout=3)
        m = re.search(r"((?:[0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2})", text)
        if m:
            mac = m.group(1)
    if not mac:
        return ""
    mac = normalize_mac(mac)
    return "" if mac in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF") else mac


def own_mac() -> str:
    node = uuid.getnode()
    if (node >> 40) & 1:  # random fallback value, not a real MAC
        return ""
    return ":".join(f"{(node >> s) & 0xFF:02X}" for s in range(40, -1, -8))


def netbios_query(ip: str, timeout: float = 1.0) -> tuple[str, str, str]:
    """NetBIOS node status (UDP/137). Returns (name, workgroup, mac)."""
    tid = os.urandom(2)
    packet = (tid + b"\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
              + b"\x20" + b"CK" + b"A" * 30 + b"\x00" + b"\x00\x21\x00\x01")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(packet, (ip, 137))
        data, _ = s.recvfrom(2048)
    except OSError:
        return "", "", ""
    finally:
        s.close()
    if len(data) < 57 or data[:2] != tid:
        return "", "", ""
    count = data[56]
    off = 57
    name = group = ""
    for _ in range(count):
        if off + 18 > len(data):
            break
        raw = data[off:off + 15].decode("ascii", errors="ignore").strip()
        suffix = data[off + 15]
        flags = struct.unpack(">H", data[off + 16:off + 18])[0]
        is_group = bool(flags & 0x8000)
        if suffix == 0x00 and not is_group and not name:
            name = raw
        elif suffix == 0x00 and is_group and not group:
            group = raw
        off += 18
    mac = ""
    if off + 6 <= len(data):
        mb = data[off:off + 6]
        if any(mb):
            mac = ":".join(f"{b:02X}" for b in mb)
    return name, group, mac


def reverse_dns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (OSError, UnicodeError):
        return ""


def _dns_read_name(data: bytes, off: int) -> tuple[str, int]:
    """Read a (possibly compressed) DNS name. Returns (name, offset after it)."""
    labels: list[str] = []
    end = None
    for _ in range(128):
        length = data[off]
        if length == 0:
            off += 1
            break
        if length & 0xC0 == 0xC0:  # compression pointer
            if end is None:
                end = off + 2
            off = ((length & 0x3F) << 8) | data[off + 1]
            continue
        labels.append(data[off + 1:off + 1 + length].decode("utf-8", errors="ignore"))
        off += 1 + length
    else:
        raise ValueError("DNS name loop")
    return ".".join(labels), (end if end is not None else off)


def mdns_name(ip: str, timeout: float = 1.0) -> str:
    """Ask the host itself for its Bonjour/mDNS name (e.g. 'Johns-iPhone.local').

    Sends a unicast PTR query to UDP/5353, which Apple devices, printers,
    Chromecasts, and Linux machines running Avahi usually answer.
    """
    rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    qname = b"".join(bytes([len(x)]) + x.encode() for x in rev.split(".")) + b"\x00"
    tid = os.urandom(2)
    query = tid + b"\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + b"\x00\x0c\x00\x01"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(query, (ip, 5353))
        data, addr = s.recvfrom(4096)
    except OSError:
        return ""
    finally:
        s.close()
    try:
        if addr[0] != ip or len(data) < 12 or not data[2] & 0x80:
            return ""
        qd, an = struct.unpack(">HH", data[4:8])
        off = 12
        for _ in range(qd):
            _, off = _dns_read_name(data, off)
            off += 4
        for _ in range(an):
            _, off = _dns_read_name(data, off)
            rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[off:off + 10])
            off += 10
            if rtype == 12:  # PTR
                name, _ = _dns_read_name(data, off)
                return name.rstrip(".")
            off += rdlen
    except (IndexError, ValueError, struct.error):
        pass
    return ""


_TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title>", re.I | re.S)


def http_info(ip: str, port: int, timeout: float = 2.0) -> tuple[str, str]:
    """GET / and return (page title, Server header)."""
    scheme = HTTP_PORTS.get(port, "http")
    try:
        if scheme == "https":
            ctx = ssl._create_unverified_context()
            conn = http.client.HTTPSConnection(ip, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(ip, port, timeout=timeout)
        conn.request("GET", "/", headers={"User-Agent": "NetScan", "Connection": "close"})
        resp = conn.getresponse()
        body = resp.read(65536)
        server = " ".join((resp.getheader("Server", "") or "").split())[:80]
        conn.close()
    except (OSError, http.client.HTTPException, ValueError):
        return "", ""
    m = _TITLE_RE.search(body)
    title = ""
    if m:
        title = html.unescape(m.group(1).decode("utf-8", errors="ignore"))
        title = " ".join(title.split())[:120]
    return title, server


def http_title(ip: str, port: int, timeout: float = 2.0) -> str:
    title, server = http_info(ip, port, timeout)
    return title or server


def wake_on_lan(mac: str, broadcast: str = "255.255.255.255", port: int = 9) -> None:
    raw = bytes.fromhex(normalize_mac(mac).replace(":", ""))
    if len(raw) != 6:
        raise ValueError("Invalid MAC address")
    packet = b"\xff" * 6 + raw * 16
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.sendto(packet, (broadcast, port))
    finally:
        s.close()


# --------------------------------------------------------------------------
# MAC vendor lookup
# --------------------------------------------------------------------------
_BUILTIN_OUI = {
    "000C29": "VMware", "005056": "VMware", "000569": "VMware", "001C14": "VMware",
    "080027": "Oracle VirtualBox", "00155D": "Microsoft Hyper-V",
    "525400": "QEMU/KVM", "00163E": "Xen", "001C42": "Parallels",
    "B827EB": "Raspberry Pi Foundation", "DCA632": "Raspberry Pi Trading",
    "E45F01": "Raspberry Pi Trading", "28CDC1": "Raspberry Pi Trading",
    "2CCF67": "Raspberry Pi Trading",
}
_oui_db: dict[str, str] | None = None
_oui_lock = threading.Lock()


def _load_oui() -> dict[str, str]:
    global _oui_db
    with _oui_lock:
        if _oui_db is None:
            db = dict(_BUILTIN_OUI)
            if OUI_CACHE.exists():
                try:
                    with open(OUI_CACHE, newline="", encoding="utf-8", errors="ignore") as f:
                        for row in csv.reader(f):
                            if len(row) >= 3 and len(row[1]) == 6:
                                db[row[1].upper()] = row[2].strip()
                except OSError:
                    pass
            _oui_db = db
        return _oui_db


def vendor_for(mac: str) -> str:
    if not mac:
        return ""
    hexs = mac.replace(":", "").upper()
    if hexs.startswith("0242"):
        return "Docker container"
    vendor = _load_oui().get(hexs[:6], "")
    if not vendor and int(hexs[:2], 16) & 0x02:
        return "(private / randomized MAC)"
    return vendor


def oui_db_size() -> int:
    return len(_load_oui())


def _manuf_to_csv(text: str) -> bytes:
    """Convert Wireshark's 'manuf' file to the IEEE CSV layout used for the cache."""
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Registry", "Assignment", "Organization Name"])
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        cols = line.split("\t")
        prefix = cols[0].strip()
        if "/" in prefix or len(cols) < 2:  # skip sub-allocated /28, /36 blocks
            continue
        hexs = re.sub(r"[^0-9A-Fa-f]", "", prefix)
        if len(hexs) != 6:
            continue
        name = (cols[2] if len(cols) > 2 and cols[2].strip() else cols[1]).strip()
        w.writerow(["MA-L", hexs.upper(), name])
    return out.getvalue().encode("utf-8")


def _macos_ssl_context() -> ssl.SSLContext | None:
    """python.org builds on macOS ship without CA certificates until the user
    runs 'Install Certificates.command'; borrow the system keychain's roots."""
    if not IS_MAC:
        return None
    pem = _run(["security", "find-certificate", "-a", "-p",
                "/System/Library/Keychains/SystemRootCertificates.keychain"], timeout=15)
    if "BEGIN CERTIFICATE" not in pem:
        return None
    ctx = ssl.create_default_context()
    ctx.load_verify_locations(cadata=pem)
    return ctx


def _download(req: urllib.request.Request, timeout: float) -> bytes:
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read()
    except urllib.error.URLError as e:
        ctx = _macos_ssl_context() if isinstance(e.reason, ssl.SSLError) else None
        if ctx is None:
            raise
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return resp.read()


def update_oui_db(urls: Iterable[str] = OUI_URLS, timeout: float = 60) -> int:
    """Download the MAC vendor registry (~3 MB). Returns number of vendors.

    Tries the IEEE registry first, then Wireshark's copy of it.
    """
    global _oui_db
    errors = []
    for url in urls:
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": "Mozilla/5.0 (compatible; NetScan)", "Accept": "*/*"})
            data = _download(req, timeout)
            if b"Assignment" in data[:300]:
                pass  # IEEE CSV
            elif b"\t" in data[:5000]:
                data = _manuf_to_csv(data.decode("utf-8", errors="ignore"))
            else:
                raise ValueError("unexpected file format")
            if data.count(b"\n") < 1000:
                raise ValueError("file too small")
            break
        except Exception as e:  # try the next source
            errors.append(f"{urllib.parse.urlsplit(url).hostname}: {e}")
    else:
        raise RuntimeError("Could not download the vendor list (" + "; ".join(errors) + ")")
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    tmp = OUI_CACHE.with_suffix(".tmp")
    tmp.write_bytes(data)
    tmp.replace(OUI_CACHE)
    with _oui_lock:
        _oui_db = None
    return oui_db_size()


# --------------------------------------------------------------------------
# Scanner
# --------------------------------------------------------------------------
@dataclass
class ScanOptions:
    ports: list[int] = field(default_factory=lambda: list(DEFAULT_PORTS))
    threads: int = 64
    timeout_ms: int = 1000
    use_ping: bool = True
    resolve_names: bool = True
    netbios: bool = True
    mdns: bool = True
    http_titles: bool = True
    upnp: bool = True
    snmp: bool = True
    snmp_community: str = "public"
    banners: bool = True
    arp_requests: bool = True     # Windows: ask each LAN address for its MAC


def _run_parallel(*fns: Callable[[], None]) -> None:
    threads = [threading.Thread(target=f, daemon=True) for f in fns]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


class Scanner:
    """Scan a list of IPs concurrently.

    on_result(HostResult) is called from worker threads for every host
    (alive or not), and again for hosts that UPnP discovery adds details to
    at the end of the scan; on_progress(done, total) likewise.
    """

    def __init__(self, targets: list[str], options: ScanOptions | None = None,
                 on_result: Callable[[HostResult], None] | None = None,
                 on_progress: Callable[[int, int], None] | None = None):
        self.targets = targets
        self.opt = options or ScanOptions()
        self.on_result = on_result
        self.on_progress = on_progress
        self._stop = threading.Event()
        self._done = 0
        self._lock = threading.Lock()
        self._primary_ip = primary_ip()
        self._local_ips = {self._primary_ip}
        self._lan = local_networks() if (self.opt.arp_requests and send_arp_available()) else []
        raise_fd_limit()

    def stop(self) -> None:
        self._stop.set()

    @property
    def stopped(self) -> bool:
        return self._stop.is_set()

    def _on_lan(self, ip: str) -> bool:
        addr = ipaddress.IPv4Address(ip)
        return any(addr in net for net in self._lan)

    def scan_host(self, ip: str) -> HostResult | None:
        if self._stop.is_set():
            return None
        opt = self.opt
        r = HostResult(ip=ip)
        timeout = opt.timeout_ms / 1000

        # Windows: an ARP request runs alongside ping/TCP and finds silent devices.
        arp_mac: list[str] = []
        arp_thread = None
        if self._lan and ip not in self._local_ips and self._on_lan(ip):
            arp_thread = threading.Thread(target=lambda: arp_mac.append(send_arp(ip)), daemon=True)
            arp_thread.start()

        if opt.use_ping:
            r.alive, r.rtt_ms, r.ttl = ping(ip, opt.timeout_ms)
            if r.alive:
                r.method = "ICMP"
        if self._stop.is_set():
            return None

        ports = sorted(set(opt.ports) | set(PROBE_PORTS))
        timing: dict = {}
        states = tcp_scan(ip, ports, timeout, timing)
        if states and not r.alive:
            r.alive, r.method = True, "TCP"
            r.rtt_ms = timing.get("first_ms")
        r.open_ports = [p for p, st in states.items() if st == "open"]

        if arp_thread is not None:
            arp_thread.join(max(timeout, 3.0))
        if ip in self._local_ips:
            r.mac = own_mac()
            r.alive, r.method = True, r.method or "local"
        else:
            r.mac = (arp_mac[0] if arp_mac else "") or arp_lookup(ip)
            if r.mac and opt.use_ping and r.ttl is None and not self._stop.is_set():
                # The device answered ARP but not the first ping. Pinging while the
                # MAC lookup is still in progress (or a device waking from power
                # save) can lose that ping, so try once more now the MAC is known.
                ok, rtt, ttl = ping(ip, opt.timeout_ms)
                if ok:
                    r.rtt_ms, r.ttl = rtt, ttl
                    r.alive, r.method = True, r.method if r.alive else "ICMP"
            if r.mac and not r.alive:
                r.alive, r.method = True, "ARP"  # firewalled host on the LAN

        if r.alive and not self._stop.is_set():
            self._enrich(r, timeout)
        return r

    def _enrich(self, r: HostResult, timeout: float) -> None:
        """Ask a live host for names and details, all protocols at once."""
        opt, ip = self.opt, r.ip
        short = min(timeout, 1.0)
        tasks: list[Callable[[], None]] = []

        def nb():
            r.netbios, r.workgroup, nb_mac = netbios_query(ip, short)
            if nb_mac and not r.mac:
                r.mac = nb_mac

        def dns():
            r.hostname = reverse_dns(ip)

        def md():
            r.mdns = mdns_name(ip, short)

        def snmp():
            info = snmp_query(ip, opt.snmp_community, short)
            r.snmp_name, r.snmp_descr = info.name, info.descr
            r.snmp_location, r.snmp_uptime = info.location, info.uptime_text

        def web():
            for p in (80, 443, 8080, 8443, 8000):
                if p in r.open_ports:
                    title, server = http_info(ip, p, max(timeout, 1.5))
                    if server:
                        r.services[p] = server
                    if title and not r.http_title:
                        r.http_title = title
            if not r.http_title:
                r.http_title = next((r.services[p] for p in (80, 443, 8080, 8443, 8000)
                                     if r.services.get(p)), "")

        def banner(port: int):
            def run():
                text = grab_banner(ip, port, max(timeout, 1.5))
                if text:
                    r.services[port] = text
            return run

        if opt.netbios:
            tasks.append(nb)
        if opt.resolve_names:
            tasks.append(dns)
        if opt.mdns:
            tasks.append(md)
        if opt.snmp:
            tasks.append(snmp)
        if opt.http_titles:
            tasks.append(web)
        if opt.banners:
            tasks += [banner(p) for p in r.open_ports if p not in NO_BANNER_PORTS]
        _run_parallel(*tasks)
        r.vendor = vendor_for(r.mac)

    def _task(self, ip: str) -> HostResult | None:
        try:
            r = self.scan_host(ip)
        except Exception as e:  # never kill the scan because of one host
            r = HostResult(ip=ip, http_title=f"error: {e}")
        with self._lock:
            self._done += 1
            done = self._done
        if r is not None and self.on_result:
            self.on_result(r)
        if self.on_progress:
            self.on_progress(done, len(self.targets))
        return r

    def run(self) -> list[HostResult]:
        results: list[HostResult] = []
        upnp: dict = {}
        upnp_thread = None
        if self.opt.upnp:
            upnp_thread = threading.Thread(
                target=lambda: upnp.update(upnp_discover(3.0, self._primary_ip, self._stop)),
                daemon=True)
            upnp_thread.start()

        with cf.ThreadPoolExecutor(max_workers=max(1, self.opt.threads)) as ex:
            futures = [ex.submit(self._task, ip) for ip in self.targets]
            try:
                for f in cf.as_completed(futures):
                    r = f.result()
                    if r is not None:
                        results.append(r)
                    if self._stop.is_set():
                        for other in futures:
                            other.cancel()
                        break
            except KeyboardInterrupt:
                self._stop.set()
                for other in futures:
                    other.cancel()
                raise

        if upnp_thread is not None:
            upnp_thread.join(10)
            if not self._stop.is_set():
                by_ip = {r.ip: r for r in results}
                for ip, info in upnp.items():
                    r = by_ip.get(ip)
                    if r is None:
                        continue
                    r.merge_upnp(info)
                    if not r.alive:  # answered UPnP but nothing else
                        r.alive, r.method = True, "UPnP"
                        r.mac = r.mac or arp_lookup(ip)
                        r.vendor = vendor_for(r.mac)
                    if self.on_result:
                        self.on_result(r)
        results.sort(key=lambda h: ipaddress.IPv4Address(h.ip))
        return results


# --------------------------------------------------------------------------
# Export
# --------------------------------------------------------------------------
EXPORT_FIELDS = ["ip", "alive", "is_new", "name", "label", "device", "hostname", "mdns", "netbios",
                 "workgroup", "mac", "vendor", "rtt_ms", "ttl", "os_guess", "open_ports",
                 "services", "http_title", "upnp_name", "upnp_model", "upnp_manufacturer",
                 "snmp_name", "snmp_descr", "snmp_location", "snmp_uptime", "notes", "method"]


def export_csv(results: list[HostResult], path: str) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=EXPORT_FIELDS, extrasaction="ignore")
        w.writeheader()
        for r in results:
            d = r.to_dict()
            d["open_ports"] = " ".join(map(str, r.open_ports))
            d["services"] = "; ".join(f"{p}: {v}" for p, v in sorted(r.services.items()))
            w.writerow(d)


def export_json(results: list[HostResult], path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump([r.to_dict() for r in results], f, indent=2)


def export_html(results: list[HostResult], path: str) -> None:
    cols = ["IP", "Name", "Device", "MAC", "Vendor", "Ping (ms)", "OS", "Open ports", "Web title"]
    rows = []
    for r in results:
        cells = [r.ip, r.name, r.device, r.mac, r.vendor,
                 "" if r.rtt_ms is None else f"{r.rtt_ms:g}",
                 r.os_guess, r.ports_text, r.http_title]
        cls = "up" if r.alive else "down"
        rows.append(f'<tr class="{cls}">' + "".join(f"<td>{html.escape(str(c))}</td>" for c in cells) + "</tr>")
    stamp = time.strftime("%Y-%m-%d %H:%M")
    alive = sum(r.alive for r in results)
    doc = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>NetScan report {stamp}</title>
<style>body{{font-family:system-ui,sans-serif;margin:2rem;color:#222}}table{{border-collapse:collapse;width:100%}}
th,td{{padding:.35rem .6rem;border-bottom:1px solid #ddd;text-align:left;font-size:.9rem}}
th{{background:#f3f4f6}}tr.down{{color:#999}}</style></head><body>
<h1>NetScan report</h1><p>{stamp} &middot; {alive} alive of {len(results)} scanned</p>
<table><thead><tr>{''.join(f'<th>{c}</th>' for c in cols)}</tr></thead><tbody>
{''.join(rows)}</tbody></table></body></html>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)


def export(results: list[HostResult], path: str) -> None:
    ext = os.path.splitext(path)[1].lower()
    {".json": export_json, ".html": export_html, ".htm": export_html}.get(ext, export_csv)(results, path)

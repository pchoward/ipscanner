"""Extra discovery protocols: UPnP/SSDP, SNMP, service banners, Windows ARP.

All standard library. Every function is defensive: devices on a network send
all kinds of malformed data, so failures return empty values instead of raising.
"""
from __future__ import annotations

import ctypes
import os
import re
import socket
import struct
import sys
import threading
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass

IS_WIN = sys.platform.startswith("win")


# --------------------------------------------------------------------------
# Windows: ask a LAN address for its MAC directly (like Advanced IP Scanner)
# --------------------------------------------------------------------------
_send_arp = None
if IS_WIN:
    try:
        _send_arp = ctypes.windll.iphlpapi.SendARP  # type: ignore[attr-defined]
        _send_arp.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
                              ctypes.POINTER(ctypes.c_ulong)]
        _send_arp.restype = ctypes.c_ulong
    except (AttributeError, OSError):
        _send_arp = None


def send_arp_available() -> bool:
    return _send_arp is not None


def send_arp(ip: str) -> str:
    """MAC of a host on the local subnet via an ARP request (Windows only).

    Finds devices that ignore ping and have every port firewalled.
    Returns '' if there is no answer (takes ~1-3 s in that case).
    """
    if _send_arp is None:
        return ""
    try:
        dest = struct.unpack("=I", socket.inet_aton(ip))[0]  # network byte order
    except OSError:
        return ""
    buf = (ctypes.c_ubyte * 8)()
    length = ctypes.c_ulong(8)
    try:
        rc = _send_arp(dest, 0, buf, ctypes.byref(length))
    except OSError:
        return ""
    if rc != 0 or length.value < 6:
        return ""
    mac = ":".join(f"{b:02X}" for b in buf[:6])
    return "" if mac in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF") else mac


# --------------------------------------------------------------------------
# UPnP / SSDP
# --------------------------------------------------------------------------
@dataclass
class UpnpInfo:
    friendly_name: str = ""
    manufacturer: str = ""
    model_name: str = ""
    model_number: str = ""
    device_type: str = ""      # e.g. MediaRenderer, InternetGatewayDevice
    server: str = ""           # SERVER header, e.g. "Linux/4.9 UPnP/1.0 Roku/9.4"

    @property
    def model(self) -> str:
        model = self.model_name
        if self.model_number and self.model_number not in model:
            model = f"{model} {self.model_number}".strip()
        return model

    @property
    def summary(self) -> str:
        name, model = self.friendly_name, self.model
        if name and model and model.lower() not in name.lower():
            return f"{name} ({model})"
        return name or model


_SSDP_ADDR = ("239.255.255.250", 1900)
_SEARCH_TARGETS = ("ssdp:all", "upnp:rootdevice")


def _ssdp_request(st: str, mx: int) -> bytes:
    return ("M-SEARCH * HTTP/1.1\r\n"
            f"HOST: {_SSDP_ADDR[0]}:{_SSDP_ADDR[1]}\r\n"
            'MAN: "ssdp:discover"\r\n'
            f"MX: {mx}\r\n"
            f"ST: {st}\r\n"
            "USER-AGENT: NetScan UPnP/1.1\r\n\r\n").encode()


def _parse_headers(data: bytes) -> dict[str, str]:
    headers = {}
    for line in data.decode("utf-8", errors="ignore").split("\r\n")[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return headers


def ssdp_search(listen: float = 3.0, interface_ip: str | None = None,
                stop: threading.Event | None = None) -> dict[str, dict[str, str]]:
    """Multicast an SSDP M-SEARCH and collect replies.

    Returns {ip: {"location": url, "server": header}} (first reply per IP,
    preferring the root device description).
    """
    found: dict[str, dict[str, str]] = {}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        if interface_ip and interface_ip != "127.0.0.1":
            try:
                s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                             socket.inet_aton(interface_ip))
                s.bind((interface_ip, 0))
            except OSError:
                pass
        s.settimeout(0.25)
        mx = max(1, int(listen) - 1)
        for _ in range(2):  # UDP may drop; send twice
            for st in _SEARCH_TARGETS:
                try:
                    s.sendto(_ssdp_request(st, mx), _SSDP_ADDR)
                except OSError:
                    return found
        deadline = time.monotonic() + listen
        while time.monotonic() < deadline:
            if stop is not None and stop.is_set():
                break
            try:
                data, (ip, _port) = s.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            h = _parse_headers(data)
            loc = h.get("location", "")
            if not loc.lower().startswith("http"):
                continue
            is_root = "rootdevice" in (h.get("st", "") + h.get("nt", "")).lower()
            if ip not in found or (is_root and not found[ip].get("root")):
                found[ip] = {"location": loc, "server": h.get("server", ""),
                             "root": "1" if is_root else ""}
    finally:
        s.close()
    return found


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def fetch_upnp_description(url: str, timeout: float = 2.0) -> UpnpInfo:
    """Download and parse a UPnP device description XML."""
    info = UpnpInfo()
    try:
        host = urllib.parse.urlsplit(url).hostname or ""
        socket.inet_aton(host)  # only fetch from plain IPs (no DNS / redirects off-LAN)
        req = urllib.request.Request(url, headers={"User-Agent": "NetScan UPnP/1.1"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read(256 * 1024)
        root = ET.fromstring(data)
    except Exception:
        return info
    device = next((el for el in root.iter() if _local(el.tag) == "device"), None)
    if device is None:
        return info
    for child in device:
        tag, text = _local(child.tag), (child.text or "").strip()
        if tag == "friendlyName":
            info.friendly_name = text[:80]
        elif tag == "manufacturer":
            info.manufacturer = text[:80]
        elif tag == "modelName":
            info.model_name = text[:80]
        elif tag == "modelNumber":
            info.model_number = text[:40]
        elif tag == "deviceType":
            parts = text.split(":")
            info.device_type = parts[3] if len(parts) > 3 else text
    return info


def upnp_discover(listen: float = 3.0, interface_ip: str | None = None,
                  stop: threading.Event | None = None) -> dict[str, UpnpInfo]:
    """SSDP search + description download. Returns {ip: UpnpInfo}."""
    replies = ssdp_search(listen, interface_ip, stop)
    results: dict[str, UpnpInfo] = {}
    lock = threading.Lock()

    def work(ip: str, reply: dict[str, str]) -> None:
        info = fetch_upnp_description(reply["location"])
        info.server = reply.get("server", "")[:120]
        with lock:
            results[ip] = info

    threads = [threading.Thread(target=work, args=item, daemon=True) for item in replies.items()]
    for t in threads:
        t.start()
    for t in threads:
        t.join(5)
    return results


# --------------------------------------------------------------------------
# SNMP v1 (sysDescr, sysName, sysUpTime, sysLocation)
# --------------------------------------------------------------------------
@dataclass
class SnmpInfo:
    descr: str = ""
    name: str = ""
    location: str = ""
    uptime_s: int | None = None

    @property
    def uptime_text(self) -> str:
        if self.uptime_s is None:
            return ""
        d, rem = divmod(self.uptime_s, 86400)
        h, rem = divmod(rem, 3600)
        m = rem // 60
        return f"{d}d {h}h {m}m" if d else f"{h}h {m}m"


_OID_DESCR = "1.3.6.1.2.1.1.1.0"
_OID_UPTIME = "1.3.6.1.2.1.1.3.0"
_OID_NAME = "1.3.6.1.2.1.1.5.0"
_OID_LOCATION = "1.3.6.1.2.1.1.6.0"


def _ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, payload: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(payload)) + payload


def _ber_int(n: int) -> bytes:
    return _tlv(0x02, n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big", signed=True))


def _ber_oid(oid: str) -> bytes:
    parts = [int(x) for x in oid.split(".")]
    body = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        enc = [p & 0x7F]
        p >>= 7
        while p:
            enc.insert(0, 0x80 | (p & 0x7F))
            p >>= 7
        body += bytes(enc)
    return _tlv(0x06, bytes(body))


def _ber_read(data: bytes, off: int) -> tuple[int, bytes, int]:
    tag = data[off]
    length = data[off + 1]
    off += 2
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(data[off:off + n], "big")
        off += n
    if off + length > len(data):
        raise ValueError("truncated BER")
    return tag, data[off:off + length], off + length


def _ber_children(payload: bytes) -> list[tuple[int, bytes]]:
    out, off = [], 0
    while off < len(payload):
        tag, value, off = _ber_read(payload, off)
        out.append((tag, value))
    return out


def snmp_request(community: str, oids: list[str], request_id: int) -> bytes:
    varbinds = b"".join(_tlv(0x30, _ber_oid(o) + b"\x05\x00") for o in oids)
    pdu = _tlv(0xA0, _ber_int(request_id) + _ber_int(0) + _ber_int(0) + _tlv(0x30, varbinds))
    return _tlv(0x30, _ber_int(0) + _tlv(0x04, community.encode()) + pdu)


def parse_snmp_response(data: bytes, oids: list[str]) -> dict[str, object]:
    """Return {oid: value} from a GetResponse (str for strings, int for numbers)."""
    _, body, _ = _ber_read(data, 0)
    parts = _ber_children(body)
    pdu = next(v for t, v in parts if t == 0xA2)
    fields = _ber_children(pdu)
    if len(fields) < 4 or int.from_bytes(fields[1][1], "big") != 0:  # error-status
        return {}
    values: dict[str, object] = {}
    for oid, (_, vb) in zip(oids, _ber_children(fields[3][1])):
        items = _ber_children(vb)
        if len(items) < 2:
            continue
        tag, val = items[1]
        if tag == 0x04:
            values[oid] = val.decode("utf-8", errors="replace").replace("\x00", "").strip()
        elif tag in (0x02, 0x41, 0x42, 0x43):  # INTEGER, Counter, Gauge, TimeTicks
            values[oid] = int.from_bytes(val, "big")
    return values


def snmp_query(ip: str, community: str = "public", timeout: float = 1.0) -> SnmpInfo:
    info = SnmpInfo()
    oids = [_OID_DESCR, _OID_NAME, _OID_UPTIME, _OID_LOCATION]
    req_id = int.from_bytes(os.urandom(3), "big")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(snmp_request(community, oids, req_id), (ip, 161))
        data, addr = s.recvfrom(8192)
        if addr[0] != ip:
            return info
        values = parse_snmp_response(data, oids)
    except (OSError, ValueError, IndexError, StopIteration):
        return info
    finally:
        s.close()
    descr = str(values.get(_OID_DESCR, ""))
    info.descr = " ".join(descr.split())[:200]
    info.name = str(values.get(_OID_NAME, ""))[:80]
    info.location = str(values.get(_OID_LOCATION, ""))[:80]
    ticks = values.get(_OID_UPTIME)
    if isinstance(ticks, int):
        info.uptime_s = ticks // 100
    return info


# --------------------------------------------------------------------------
# Service banners
# --------------------------------------------------------------------------
# Open ports where waiting for a greeting is pointless (web, Windows RPC/SMB,
# RDP, DNS, Apple sync); every other open port gets a short banner read, which
# catches SSH, FTP, SMTP, MySQL, VNC... even on non-standard ports.
NO_BANNER_PORTS = {53, 80, 135, 139, 443, 445, 3389, 5353, 8000, 8080, 8443, 62078,
                   9100, 631, 554, 1900, 5000}
_PRINTABLE = re.compile(r"[^\x20-\x7e]+")


def parse_banner(port: int, data: bytes) -> str:
    if not data:
        return ""
    if data.startswith(b"SSH-"):
        line = data.split(b"\n", 1)[0].decode("ascii", errors="ignore").strip()
        soft = line.split("-", 2)[2] if line.count("-") >= 2 else line
        product, _, comment = soft.partition(" ")
        product = product.replace("_", " ")
        distro = comment.split("-")[0].split()[0] if comment.strip() else ""
        return f"{product} {distro}".strip()
    if port == 3306 and len(data) > 5 and data[4] == 10:  # MySQL handshake v10
        version = data[5:].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
        if version.startswith("5.5.5-"):  # MariaDB compatibility prefix
            version = version[6:]
        return ("MariaDB " if "mariadb" in version.lower() else "MySQL ") + \
            version.replace("-MariaDB", "").split("-")[0]
    if data.startswith(b"RFB "):
        v = data[4:11].decode("ascii", errors="ignore")
        try:
            major, minor = v.split(".")
            return f"VNC (RFB {int(major)}.{int(minor)})"
        except ValueError:
            return "VNC"
    text = data.split(b"\n", 1)[0].decode("utf-8", errors="ignore")
    text = _PRINTABLE.sub(" ", text).strip()
    text = re.sub(r"^(\d{3}[ -]|\+OK |\* OK )", "", text).strip()
    return text[:80]


def grab_banner(ip: str, port: int, timeout: float = 1.5) -> str:
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            data = s.recv(1024)
    except OSError:
        return ""
    return parse_banner(port, data)

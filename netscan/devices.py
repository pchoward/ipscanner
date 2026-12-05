"""Device history: remembers every device ever seen, keyed by MAC address.

Stored in ~/.netscan/devices.db (SQLite). Lets you give devices your own
names and notes, and flags devices that have never been seen before.
"""
from __future__ import annotations

import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from .core import DATA_DIR, HostResult

DB_FILE = DATA_DIR / "devices.db"


@dataclass
class Device:
    key: str
    mac: str
    label: str
    notes: str
    first_seen: float
    last_seen: float
    last_ip: str
    last_name: str
    vendor: str


def device_key(r: HostResult) -> str:
    """Identify a device by MAC; fall back to IP when no MAC is visible
    (hosts on another subnet)."""
    return r.mac if r.mac else f"ip:{r.ip}"


class DeviceDB:
    def __init__(self, path: Path | str = DB_FILE):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.execute("""CREATE TABLE IF NOT EXISTS devices (
            key TEXT PRIMARY KEY, mac TEXT, label TEXT DEFAULT '', notes TEXT DEFAULT '',
            first_seen REAL, last_seen REAL, last_ip TEXT, last_name TEXT DEFAULT '',
            vendor TEXT DEFAULT '')""")
        self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def count(self) -> int:
        with self._lock:
            return self._db.execute("SELECT COUNT(*) FROM devices").fetchone()[0]

    def get(self, key: str) -> Device | None:
        with self._lock:
            row = self._db.execute(
                "SELECT key, mac, label, notes, first_seen, last_seen, last_ip, last_name, vendor "
                "FROM devices WHERE key = ?", (key,)).fetchone()
        return Device(*row) if row else None

    def all(self) -> list[Device]:
        with self._lock:
            rows = self._db.execute(
                "SELECT key, mac, label, notes, first_seen, last_seen, last_ip, last_name, vendor "
                "FROM devices ORDER BY last_seen DESC").fetchall()
        return [Device(*r) for r in rows]

    def record(self, r: HostResult, scan_started: float, baseline: bool = False) -> None:
        """Save a live host and fill r.label / r.notes / r.first_seen / r.is_new.

        A device is "new" if this scan is the first time it was seen. During the
        very first scan (``baseline``) nothing is flagged, so you aren't told that
        all 30 devices on your network are new.
        """
        if not r.alive:
            return
        key = device_key(r)
        now = time.time()
        with self._lock:
            row = self._db.execute("SELECT label, notes, first_seen FROM devices WHERE key = ?",
                                   (key,)).fetchone()
            if row is None:
                self._db.execute(
                    "INSERT INTO devices (key, mac, first_seen, last_seen, last_ip, last_name, vendor) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (key, r.mac, now, now, r.ip, r.auto_name, r.vendor))
                label, notes, first_seen = "", "", now
            else:
                label, notes, first_seen = row
                self._db.execute(
                    "UPDATE devices SET last_seen = ?, last_ip = ?, "
                    "last_name = CASE WHEN ? != '' THEN ? ELSE last_name END, "
                    "vendor = CASE WHEN ? != '' THEN ? ELSE vendor END WHERE key = ?",
                    (now, r.ip, r.auto_name, r.auto_name, r.vendor, r.vendor, key))
            self._db.commit()
        r.label, r.notes, r.first_seen = label or "", notes or "", first_seen
        r.is_new = (not baseline) and first_seen >= scan_started

    def set_label(self, key: str, label: str, notes: str | None = None) -> None:
        with self._lock:
            if notes is None:
                self._db.execute("UPDATE devices SET label = ? WHERE key = ?", (label, key))
            else:
                self._db.execute("UPDATE devices SET label = ?, notes = ? WHERE key = ?",
                                 (label, notes, key))
            self._db.commit()

    def forget(self, key: str) -> None:
        with self._lock:
            self._db.execute("DELETE FROM devices WHERE key = ?", (key,))
            self._db.commit()

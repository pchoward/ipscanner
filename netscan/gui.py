"""Tkinter desktop interface for NetScan."""
from __future__ import annotations

import ipaddress
import json
import queue
import shutil
import subprocess
import sys
import threading
import time
import tkinter as tk
import webbrowser
from tkinter import filedialog, messagebox, simpledialog, ttk

from . import __version__
from .core import (DATA_DIR, DEFAULT_PORTS, OUI_CACHE, HTTP_PORTS, IS_MAC, IS_WIN, HostResult,
                   ScanOptions, Scanner, default_range, export, local_networks,
                   oui_db_size, parse_ports, parse_targets, update_oui_db, wake_on_lan)
from .devices import DeviceDB, device_key
from .discovery import send_arp_available

SETTINGS_FILE = DATA_DIR / "settings.json"

COLUMNS = [  # id, heading, width, anchor
    ("status", "Status", 70, "w"),
    ("ip", "IP Address", 115, "w"),
    ("name", "Name", 190, "w"),
    ("device", "Device", 200, "w"),
    ("mac", "MAC Address", 135, "w"),
    ("vendor", "Manufacturer", 190, "w"),
    ("rtt", "Ping", 80, "e"),
    ("os", "OS guess", 135, "w"),
    ("ports", "Open Ports", 210, "w"),
    ("workgroup", "Workgroup", 100, "w"),
    ("http", "Web", 200, "w"),
    ("first", "First seen", 145, "w"),
]
AUTO_RESCAN_CHOICES = [0, 1, 5, 15, 30, 60]  # minutes


def _fmt_time(ts: float | None) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)) if ts else ""


def _cell(r: HostResult, col: str) -> str:
    if col == "status":
        if not r.alive:
            return "○ Offline"
        return "★ New" if r.is_new else "● Online"
    if col == "first":
        return _fmt_time(r.first_seen)
    if col == "rtt":
        return "" if r.rtt_ms is None else f"{r.rtt_ms:g} ms"
    return {
        "ip": r.ip, "name": r.name, "device": r.device, "mac": r.mac, "vendor": r.vendor, "os": r.os_guess,
        "ports": r.ports_text, "workgroup": r.workgroup, "http": r.http_title,
    }[col]


def _sort_key(r: HostResult, col: str):
    if col == "ip":
        return int(ipaddress.IPv4Address(r.ip))
    if col == "rtt":
        return r.rtt_ms if r.rtt_ms is not None else float("inf")
    if col == "status":
        return (not r.alive, not r.is_new, int(ipaddress.IPv4Address(r.ip)))
    if col == "first":
        return r.first_seen or float("inf")
    if col == "ports":
        return (-len(r.open_ports), r.open_ports)
    v = _cell(r, col).lower()
    return (v == "", v)  # empty values last


def _launch(cmd: list[str]) -> None:
    kw = {}
    if IS_WIN:
        kw["creationflags"] = 0x00000010  # CREATE_NEW_CONSOLE
    subprocess.Popen(cmd, **kw)


def open_in_terminal(command: str) -> None:
    """Run a shell command (ssh, ping -t ...) in a new terminal window."""
    if IS_WIN:
        _launch(["cmd", "/k", command])
    elif IS_MAC:
        script = f'tell application "Terminal" to do script "{command}"\ntell application "Terminal" to activate'
        subprocess.Popen(["osascript", "-e", script])
    else:
        for term, args in (("x-terminal-emulator", ["-e"]), ("gnome-terminal", ["--"]),
                           ("konsole", ["-e"]), ("xfce4-terminal", ["-x"]), ("xterm", ["-e"])):
            if shutil.which(term):
                subprocess.Popen([term, *args, "sh", "-c", f"{command}; exec $SHELL"])
                return
        raise RuntimeError("No terminal emulator found")


def open_url(url: str) -> None:
    if IS_WIN:
        import os
        os.startfile(url)  # type: ignore[attr-defined]
    elif IS_MAC:
        subprocess.Popen(["open", url])
    else:
        subprocess.Popen(["xdg-open", url])


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("NetScan")
        self.geometry("1280x700")
        self.minsize(900, 450)

        self.results: dict[str, HostResult] = {}
        self.events: queue.Queue = queue.Queue()
        self.scanner: Scanner | None = None
        self.scan_thread: threading.Thread | None = None
        self.scan_started = 0.0
        self.sort_col, self.sort_rev = "ip", False
        self.settings = self._load_settings()
        try:
            self.db: DeviceDB | None = DeviceDB()
        except Exception:  # history is a bonus; never stop the app over it
            self.db = None
        self.scan_wall = 0.0          # wall-clock start of the current scan
        self.baseline = False         # first scan ever: don't flag everything as new
        self.new_devices: list[HostResult] = []
        self.auto_job: str | None = None
        self.next_scan_at: float | None = None
        self.hidden_cols = set(self.settings.get("hidden_columns", ["workgroup"]))

        self._style()
        self._build_menu()
        self._build_toolbar()
        self._build_table()
        self._build_statusbar()
        self._build_context_menu()
        self._apply_columns()

        self.bind("<Return>", lambda e: self.toggle_scan())
        self.bind("<F5>", lambda e: self.toggle_scan())
        self.bind("<Control-f>", lambda e: (self.filter_entry.focus_set(), "break"))
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.after(100, self._drain_events)
        self.after(700, self._offer_vendor_db)
        self.after(1000, self._tick)

    def _offer_vendor_db(self) -> None:
        if OUI_CACHE.exists() or self.settings.get("oui_declined"):
            return
        if messagebox.askyesno(
                "Manufacturer names",
                "Download the official MAC vendor list (about 3 MB, from ieee.org) so "
                "NetScan can show who made each device?\n\n"
                "You can do this later from Tools → Update MAC vendor database.", parent=self):
            self.update_vendors()
        else:
            self.settings["oui_declined"] = True
            self._save_settings()

    # ------------------------------------------------------------------ UI
    def _style(self) -> None:
        style = ttk.Style(self)
        if "clam" in style.theme_names() and not (IS_WIN or IS_MAC):
            style.theme_use("clam")
        style.configure("Treeview", rowheight=24)
        style.configure("Accent.TButton", padding=(14, 4))

    def _build_menu(self) -> None:
        bar = tk.Menu(self)
        f = tk.Menu(bar, tearoff=False)
        f.add_command(label="Export results…", accelerator="Ctrl+S", command=self.export)
        f.add_separator()
        f.add_command(label="Exit", command=self.on_close)
        bar.add_cascade(label="File", menu=f)

        v = tk.Menu(bar, tearoff=False)
        self.show_dead = tk.BooleanVar(value=self.settings.get("show_dead", False))
        v.add_checkbutton(label="Show offline hosts", variable=self.show_dead,
                          command=self.refresh_table)
        v.add_command(label="Clear results", command=self.clear)
        cols = tk.Menu(v, tearoff=False)
        self.col_vars: dict[str, tk.BooleanVar] = {}
        for cid, heading, *_ in COLUMNS:
            if cid in ("ip",):
                continue
            var = tk.BooleanVar(value=cid not in self.hidden_cols)
            self.col_vars[cid] = var
            cols.add_checkbutton(label=heading, variable=var, command=self._columns_changed)
        v.add_cascade(label="Columns", menu=cols)
        bar.add_cascade(label="View", menu=v)

        s = tk.Menu(bar, tearoff=False)
        self.opt_ping = tk.BooleanVar(value=self.settings.get("ping", True))
        self.opt_dns = tk.BooleanVar(value=self.settings.get("dns", True))
        self.opt_netbios = tk.BooleanVar(value=self.settings.get("netbios", True))
        self.opt_mdns = tk.BooleanVar(value=self.settings.get("mdns", True))
        self.opt_http = tk.BooleanVar(value=self.settings.get("http", True))
        s.add_checkbutton(label="ICMP ping", variable=self.opt_ping)
        s.add_checkbutton(label="Resolve DNS names", variable=self.opt_dns)
        s.add_checkbutton(label="NetBIOS names (Windows hosts)", variable=self.opt_netbios)
        s.add_checkbutton(label="Bonjour/mDNS names (Apple, printers, Linux)",
                          variable=self.opt_mdns)
        s.add_checkbutton(label="Fetch web page titles", variable=self.opt_http)
        self.opt_upnp = tk.BooleanVar(value=self.settings.get("upnp", True))
        self.opt_snmp = tk.BooleanVar(value=self.settings.get("snmp", True))
        self.opt_banners = tk.BooleanVar(value=self.settings.get("banners", True))
        self.opt_arp = tk.BooleanVar(value=self.settings.get("arp_requests", True))
        self.snmp_community = self.settings.get("snmp_community", "public")
        s.add_checkbutton(label="UPnP device names and models (TVs, media, routers)",
                          variable=self.opt_upnp)
        s.add_checkbutton(label="SNMP (routers, switches, printers, NAS)", variable=self.opt_snmp)
        s.add_checkbutton(label="Service versions (SSH, FTP, mail, databases…)",
                          variable=self.opt_banners)
        if send_arp_available():
            s.add_checkbutton(label="ARP requests (find silent devices on the LAN)",
                              variable=self.opt_arp)
        s.add_command(label="SNMP community…", command=self.set_snmp_community)
        s.add_separator()
        auto = tk.Menu(s, tearoff=False)
        self.auto_minutes = tk.IntVar(value=self.settings.get("auto_rescan", 0))
        for m in AUTO_RESCAN_CHOICES:
            auto.add_radiobutton(label="Off" if m == 0 else f"Every {m} minute{'s' * (m > 1)}",
                                 value=m, variable=self.auto_minutes,
                                 command=self._auto_rescan_changed)
        s.add_cascade(label="Auto-rescan", menu=auto)
        self.opt_alert = tk.BooleanVar(value=self.settings.get("alert_new", True))
        s.add_checkbutton(label="Alert when a new device joins", variable=self.opt_alert)
        s.add_separator()
        s.add_command(label="Restore default ports", command=lambda: self.ports_var.set(
            ",".join(map(str, DEFAULT_PORTS))))
        bar.add_cascade(label="Options", menu=s)

        t = tk.Menu(bar, tearoff=False)
        t.add_command(label="Known devices…", accelerator="Ctrl+K", command=self.known_devices)
        t.add_command(label="Wake-on-LAN…", command=self.wol_dialog)
        t.add_command(label="Update MAC vendor database", command=self.update_vendors)
        bar.add_cascade(label="Tools", menu=t)

        h = tk.Menu(bar, tearoff=False)
        h.add_command(label="Range syntax", command=self.help_ranges)
        h.add_command(label="About", command=lambda: messagebox.showinfo(
            "About NetScan", f"NetScan {__version__}\nFast cross-platform network scanner.\n\n"
                             f"Vendor database: {oui_db_size():,} entries"))
        bar.add_cascade(label="Help", menu=h)
        self.config(menu=bar)
        self.bind("<Control-s>", lambda e: self.export())
        self.bind("<Control-k>", lambda e: self.known_devices())

    def _build_toolbar(self) -> None:
        bar = ttk.Frame(self, padding=(8, 8, 8, 4))
        bar.pack(fill="x")

        self.scan_btn = ttk.Button(bar, text="▶  Scan", style="Accent.TButton",
                                   command=self.toggle_scan)
        self.scan_btn.grid(row=0, column=0, rowspan=2, sticky="ns", padx=(0, 10))

        ttk.Label(bar, text="IP range:").grid(row=0, column=1, sticky="w")
        self.range_var = tk.StringVar(value=self.settings.get("range") or default_range())
        self.range_entry = ttk.Combobox(bar, textvariable=self.range_var, width=42)
        self.range_entry.grid(row=0, column=2, sticky="we", padx=4)
        self.range_entry.configure(postcommand=self._fill_networks)
        ttk.Button(bar, text="My network", command=self.use_local_network).grid(row=0, column=3, padx=2)

        ttk.Label(bar, text="Ports:").grid(row=1, column=1, sticky="w", pady=(4, 0))
        self.ports_var = tk.StringVar(value=self.settings.get(
            "ports", ",".join(map(str, DEFAULT_PORTS))))
        ttk.Entry(bar, textvariable=self.ports_var, width=42).grid(
            row=1, column=2, sticky="we", padx=4, pady=(4, 0))

        opts = ttk.Frame(bar)
        opts.grid(row=0, column=4, rowspan=2, sticky="w", padx=(14, 0))
        ttk.Label(opts, text="Threads").grid(row=0, column=0, sticky="w")
        self.threads_var = tk.IntVar(value=self.settings.get("threads", 64))
        ttk.Spinbox(opts, from_=1, to=512, increment=16, width=6,
                    textvariable=self.threads_var).grid(row=0, column=1, padx=4)
        ttk.Label(opts, text="Timeout (ms)").grid(row=1, column=0, sticky="w", pady=(4, 0))
        self.timeout_var = tk.IntVar(value=self.settings.get("timeout", 1000))
        ttk.Spinbox(opts, from_=100, to=10000, increment=100, width=6,
                    textvariable=self.timeout_var).grid(row=1, column=1, padx=4, pady=(4, 0))

        ttk.Label(bar, text="Filter:").grid(row=0, column=5, sticky="e", padx=(14, 4))
        self.filter_var = tk.StringVar()
        self.filter_var.trace_add("write", lambda *a: self.refresh_table())
        self.filter_entry = ttk.Entry(bar, textvariable=self.filter_var, width=22)
        self.filter_entry.grid(row=0, column=6, sticky="we")
        ttk.Checkbutton(bar, text="Show offline", variable=self.show_dead,
                        command=self.refresh_table).grid(row=1, column=6, sticky="w", pady=(4, 0))
        bar.columnconfigure(2, weight=1)

    def _build_table(self) -> None:
        frame = ttk.Frame(self, padding=(8, 0, 8, 0))
        frame.pack(fill="both", expand=True)
        ids = [c[0] for c in COLUMNS]
        self.tree = ttk.Treeview(frame, columns=ids, show="headings", selectmode="extended")
        for cid, heading, width, anchor in COLUMNS:
            self.tree.heading(cid, text=heading, command=lambda c=cid: self.sort_by(c))
            self.tree.column(cid, width=width, anchor=anchor, stretch=cid in ("name", "http", "vendor"))
        ysb = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        xsb = ttk.Scrollbar(frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=ysb.set, xscrollcommand=xsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        ysb.grid(row=0, column=1, sticky="ns")
        xsb.grid(row=1, column=0, sticky="we")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        self.tree.tag_configure("up", foreground="#0a7d32")
        self.tree.tag_configure("down", foreground="#9a9a9a")
        self.tree.tag_configure("new", background="#fff1b8", foreground="#7a4b00")
        self.tree.bind("<F2>", lambda e: self.rename_selected())
        self.tree.bind("<Double-1>", lambda e: self.show_details())
        self.tree.bind("<Button-3>", self._popup)
        self.tree.bind("<Button-2>" if IS_MAC else "<Control-Button-1>", self._popup)
        self.tree.bind("<Control-c>", lambda e: self.copy_field("ip"))
        self.tree.bind("<Control-a>", lambda e: self.tree.selection_set(self.tree.get_children()))
        self._update_headings()

    def _build_statusbar(self) -> None:
        bar = ttk.Frame(self, padding=(8, 4))
        bar.pack(fill="x")
        self.status_var = tk.StringVar(value="Ready. Press Enter or click Scan.")
        ttk.Label(bar, textvariable=self.status_var).pack(side="left")
        self.progress = ttk.Progressbar(bar, length=260, mode="determinate")
        self.progress.pack(side="right")
        self.count_var = tk.StringVar()
        ttk.Label(bar, textvariable=self.count_var).pack(side="right", padx=10)

    def _build_context_menu(self) -> None:
        m = tk.Menu(self, tearoff=False)
        m.add_command(label="Details…", command=self.show_details)
        m.add_command(label="Rename / notes…", accelerator="F2", command=self.rename_selected)
        m.add_command(label="Rescan", command=self.rescan_selected)
        m.add_separator()
        m.add_command(label="Open HTTP", command=lambda: self.open_web("http"))
        m.add_command(label="Open HTTPS", command=lambda: self.open_web("https"))
        m.add_command(label="Browse shares (SMB)", command=self.open_smb)
        m.add_command(label="Remote Desktop (RDP)", command=self.open_rdp)
        m.add_command(label="SSH", command=lambda: self.in_terminal("ssh {ip}"))
        m.add_command(label="Ping continuously",
                      command=lambda: self.in_terminal("ping -t {ip}" if IS_WIN else "ping {ip}"))
        m.add_command(label="Traceroute",
                      command=lambda: self.in_terminal("tracert {ip}" if IS_WIN else "traceroute {ip}"))
        m.add_command(label="Wake-on-LAN", command=self.wol_selected)
        m.add_separator()
        cp = tk.Menu(m, tearoff=False)
        cp.add_command(label="IP address", command=lambda: self.copy_field("ip"))
        cp.add_command(label="Name", command=lambda: self.copy_field("name"))
        cp.add_command(label="MAC address", command=lambda: self.copy_field("mac"))
        cp.add_command(label="Whole row", command=lambda: self.copy_field("row"))
        m.add_cascade(label="Copy", menu=cp)
        m.add_command(label="Remove from list", command=self.remove_selected)
        self.menu = m

    # -------------------------------------------------------------- scanning
    def toggle_scan(self) -> None:
        if self.scan_thread and self.scan_thread.is_alive():
            if self.scanner:
                self.scanner.stop()
            self.status_var.set("Stopping…")
            self.scan_btn.state(["disabled"])
            return
        self.start_scan()

    def _scan_options(self) -> ScanOptions:
        return ScanOptions(
            ports=parse_ports(self.ports_var.get()) if self.ports_var.get().strip() else [],
            threads=max(1, int(self.threads_var.get())),
            timeout_ms=max(50, int(self.timeout_var.get())),
            use_ping=self.opt_ping.get(), resolve_names=self.opt_dns.get(),
            netbios=self.opt_netbios.get(), mdns=self.opt_mdns.get(),
            http_titles=self.opt_http.get(), upnp=self.opt_upnp.get(), snmp=self.opt_snmp.get(),
            snmp_community=self.snmp_community, banners=self.opt_banners.get(),
            arp_requests=self.opt_arp.get())

    def start_scan(self, targets: list[str] | None = None) -> None:
        try:
            if targets is None:
                targets = parse_targets(self.range_var.get())
            opts = self._scan_options()
        except (ValueError, OSError, tk.TclError) as e:
            messagebox.showerror("Invalid input", str(e))
            return
        if not targets:
            messagebox.showerror("Invalid input", "Enter an IP range to scan.")
            return
        self._save_settings()
        self._cancel_auto_rescan()
        # Old rows stay visible and are updated in place as fresh results arrive.
        self.scan_wall = time.time()
        self.baseline = self.db is not None and self.db.count() == 0
        self.new_devices = []

        self.scanner = Scanner(
            targets, opts,
            on_result=lambda r: self.events.put(("result", r)),
            on_progress=lambda d, t: self.events.put(("progress", (d, t))))
        self.progress.configure(maximum=len(targets), value=0)
        self.scan_btn.configure(text="■  Stop")
        self.status_var.set(f"Scanning {len(targets)} addresses…")
        self.scan_started = time.monotonic()
        scanner = self.scanner

        def worker():
            try:
                scanner.run()
            except Exception as e:
                self.events.put(("error", e))
            self.events.put(("done", scanner))

        self.scan_thread = threading.Thread(target=worker, daemon=True)
        self.scan_thread.start()

    def _drain_events(self) -> None:
        try:
            for _ in range(500):
                kind, data = self.events.get_nowait()
                if kind == "result":
                    self._record(data)
                    self.results[data.ip] = data
                    self._upsert_row(data)
                elif kind == "progress":
                    done, total = data
                    self.progress.configure(value=done)
                    self.status_var.set(f"Scanning… {done}/{total}")
                elif kind == "error":
                    messagebox.showerror("NetScan", str(data))
                elif kind == "done":
                    self._scan_finished(data)
                elif kind == "vendors":
                    self._vendors_updated(data)
        except queue.Empty:
            pass
        self.after(80, self._drain_events)

    def _scan_finished(self, scanner: Scanner) -> None:
        elapsed = time.monotonic() - self.scan_started
        self.scan_btn.state(["!disabled"])
        self.scan_btn.configure(text="▶  Scan")
        word = "Stopped" if scanner.stopped else "Finished"
        alive = sum(1 for ip in scanner.targets if ip in self.results and self.results[ip].alive)
        msg = f"{word}: {alive} of {len(scanner.targets)} hosts online ({elapsed:.1f}s)"
        if self.new_devices:
            msg += f" · {len(self.new_devices)} new"
        elif self.baseline:
            msg += " · devices saved to history"
        self.status_var.set(msg)
        self.title(f"NetScan – {len(self.new_devices)} new device(s)" if self.new_devices
                   else "NetScan")
        self.refresh_table()  # apply sort order to the final list
        if self.new_devices and self.opt_alert.get():
            self._alert_new(self.new_devices)
        if not scanner.stopped:
            self._schedule_auto_rescan()

    # ----------------------------------------------------------------- table
    def _visible(self, r: HostResult) -> bool:
        if not r.alive and not self.show_dead.get():
            return False
        q = self.filter_var.get().strip().lower()
        if not q:
            return True
        hay = " ".join(_cell(r, c) for c, *_ in COLUMNS).lower()
        return all(word in hay for word in q.split())

    def _upsert_row(self, r: HostResult) -> None:
        values = [_cell(r, c) for c, *_ in COLUMNS]
        tags = self._tags(r)
        if not self._visible(r):
            if self.tree.exists(r.ip):
                self.tree.delete(r.ip)
        elif self.tree.exists(r.ip):
            self.tree.item(r.ip, values=values, tags=tags)
        else:
            # keep rows ordered while the scan is running
            key = _sort_key(r, self.sort_col)
            index = "end"
            children = self.tree.get_children()
            for i, iid in enumerate(children if len(children) < 3000 else ()):
                other = self.results.get(iid)
                if other is None:
                    continue
                k = _sort_key(other, self.sort_col)
                if (k < key) if self.sort_rev else (k > key):
                    index = i
                    break
            self.tree.insert("", index, iid=r.ip, values=values, tags=tags)
        self._update_count()

    def refresh_table(self) -> None:
        sel = set(self.tree.selection())
        self.tree.delete(*self.tree.get_children())
        rows = sorted(self.results.values(), key=lambda r: _sort_key(r, self.sort_col),
                      reverse=self.sort_rev)
        for r in rows:
            if self._visible(r):
                self.tree.insert("", "end", iid=r.ip, values=[_cell(r, c) for c, *_ in COLUMNS],
                                 tags=self._tags(r))
        keep = [i for i in sel if self.tree.exists(i)]
        if keep:
            self.tree.selection_set(keep)
        self._update_count()

    def _update_count(self) -> None:
        self._tick(reschedule=False)

    def sort_by(self, col: str) -> None:
        if self.sort_col == col:
            self.sort_rev = not self.sort_rev
        else:
            self.sort_col, self.sort_rev = col, False
        self._update_headings()
        self.refresh_table()

    def _update_headings(self) -> None:
        for cid, heading, *_ in COLUMNS:
            arrow = (" ▼" if self.sort_rev else " ▲") if cid == self.sort_col else ""
            self.tree.heading(cid, text=heading + arrow)

    def clear(self) -> None:
        self.results.clear()
        self.refresh_table()
        self.progress.configure(value=0)
        self.status_var.set("Cleared.")

    # -------------------------------------------------------------- actions
    def selected(self) -> list[HostResult]:
        return [self.results[i] for i in self.tree.selection() if i in self.results]

    def _first(self) -> HostResult | None:
        sel = self.selected()
        return sel[0] if sel else None

    def _popup(self, event) -> None:
        row = self.tree.identify_row(event.y)
        if row and row not in self.tree.selection():
            self.tree.selection_set(row)
        if self.tree.selection():
            self.menu.tk_popup(event.x_root, event.y_root)

    def copy_field(self, field: str) -> None:
        sel = self.selected()
        if not sel:
            return
        if field == "row":
            text = "\n".join("\t".join(_cell(r, c) for c, *_ in COLUMNS) for r in sel)
        else:
            text = "\n".join(getattr(r, field) for r in sel)
        self.clipboard_clear()
        self.clipboard_append(text)
        self.status_var.set("Copied to clipboard.")

    def open_web(self, scheme: str) -> None:
        r = self._first()
        if not r:
            return
        port = next((p for p, s in HTTP_PORTS.items() if s == scheme and p in r.open_ports), None)
        default = 80 if scheme == "http" else 443
        host = r.ip if port in (None, default) else f"{r.ip}:{port}"
        webbrowser.open(f"{scheme}://{host}/")

    def open_smb(self) -> None:
        r = self._first()
        if r:
            self._try(lambda: subprocess.Popen(["explorer", f"\\\\{r.ip}"]) if IS_WIN
                      else open_url(f"smb://{r.ip}/"))

    def open_rdp(self) -> None:
        r = self._first()
        if not r:
            return
        if IS_WIN:
            self._try(lambda: subprocess.Popen(["mstsc", f"/v:{r.ip}"]))
        elif IS_MAC:
            self._try(lambda: open_url(f"rdp://full%20address=s:{r.ip}"))
        else:
            tool = next((t for t in ("xfreerdp", "remmina", "rdesktop") if shutil.which(t)), None)
            if tool is None:
                messagebox.showerror("RDP", "Install xfreerdp, remmina or rdesktop.")
            else:
                args = {"xfreerdp": [f"/v:{r.ip}"], "remmina": ["-c", f"rdp://{r.ip}"],
                        "rdesktop": [r.ip]}[tool]
                self._try(lambda: subprocess.Popen([tool, *args]))

    def in_terminal(self, template: str) -> None:
        r = self._first()
        if r:
            self._try(lambda: open_in_terminal(template.format(ip=r.ip)))

    def _try(self, fn) -> None:
        try:
            fn()
        except Exception as e:
            messagebox.showerror("NetScan", str(e))

    def rescan_selected(self) -> None:
        sel = [r.ip for r in self.selected()]
        if not sel:
            return
        if self.scan_thread and self.scan_thread.is_alive():
            messagebox.showinfo("NetScan", "Wait for the current scan to finish.")
            return
        self.start_scan(sel)

    def remove_selected(self) -> None:
        for r in self.selected():
            self.results.pop(r.ip, None)
            self.tree.delete(r.ip)
        self._update_count()

    def wol_selected(self) -> None:
        sent = []
        for r in self.selected():
            if r.mac:
                self._try(lambda m=r.mac: wake_on_lan(m))
                sent.append(r.mac)
        if sent:
            self.status_var.set(f"Wake-on-LAN sent to {', '.join(sent)}")
        else:
            messagebox.showinfo("Wake-on-LAN", "No MAC address known for the selected host(s).")

    def wol_dialog(self) -> None:
        r = self._first()
        mac = simpledialog.askstring("Wake-on-LAN", "MAC address of the computer to wake:",
                                     initialvalue=r.mac if r else "", parent=self)
        if mac:
            try:
                wake_on_lan(mac)
                self.status_var.set(f"Wake-on-LAN sent to {mac}")
            except (ValueError, OSError) as e:
                messagebox.showerror("Wake-on-LAN", str(e))

    def show_details(self) -> None:
        r = self._first()
        if not r:
            return
        win = tk.Toplevel(self)
        win.title(f"{r.name or r.ip} – details")
        win.transient(self)
        lines = [
            ("Status", "Online" if r.alive else "Offline"),
            ("Detected via", r.method), ("IP address", r.ip), ("DNS name", r.hostname),
            ("Bonjour name", r.mdns),
            ("NetBIOS name", r.netbios), ("Workgroup", r.workgroup), ("MAC address", r.mac),
            ("Manufacturer", r.vendor),
            ("Ping", "" if r.rtt_ms is None else f"{r.rtt_ms:g} ms"),
            ("TTL", "" if r.ttl is None else str(r.ttl)), ("OS guess", r.os_guess),
            ("Open ports", r.ports_text), ("Web title", r.http_title),
            ("UPnP name", r.upnp_name), ("UPnP model", r.upnp_model),
            ("UPnP maker / type", " / ".join(x for x in (r.upnp_manufacturer, r.upnp_type) if x)),
            ("SNMP name", r.snmp_name), ("SNMP description", r.snmp_descr),
            ("SNMP location", r.snmp_location), ("Uptime (SNMP)", r.snmp_uptime),
            ("Your name", r.label), ("Notes", r.notes),
            ("First seen", _fmt_time(r.first_seen)),
        ]
        frm = ttk.Frame(win, padding=14)
        frm.pack(fill="both", expand=True)
        for i, (k, v) in enumerate(lines):
            ttk.Label(frm, text=k + ":", font=("TkDefaultFont", 9, "bold")).grid(
                row=i, column=0, sticky="nw", padx=(0, 10), pady=2)
            e = ttk.Entry(frm, width=55)
            e.insert(0, v or "—")
            e.state(["readonly"])
            e.grid(row=i, column=1, sticky="we", pady=2)
        ttk.Button(frm, text="Close", command=win.destroy).grid(
            row=len(lines), column=1, sticky="e", pady=(10, 0))
        win.bind("<Escape>", lambda e: win.destroy())

    # ------------------------------------------------------- device history
    def _tags(self, r: HostResult) -> tuple[str, ...]:
        if not r.alive:
            return ("down",)
        return ("new",) if r.is_new else ("up",)

    def _record(self, r: HostResult) -> None:
        if self.db is None or not r.alive:
            return
        try:
            self.db.record(r, self.scan_wall, self.baseline)
        except Exception:
            return
        if r.is_new and all(n.ip != r.ip for n in self.new_devices):
            self.new_devices.append(r)

    def rename_selected(self) -> None:
        r = self._first()
        if not r:
            return
        if self.db is None or not r.alive:
            messagebox.showinfo("Rename", "Only online devices can be renamed.")
            return
        key = device_key(r)
        win = tk.Toplevel(self)
        win.title("Rename device")
        win.transient(self)
        win.resizable(False, False)
        frm = ttk.Frame(win, padding=14)
        frm.pack(fill="both", expand=True)
        ttk.Label(frm, text=f"{r.ip}   {r.mac or 'no MAC'}   {r.vendor}").grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, 8))
        ttk.Label(frm, text="Name:").grid(row=1, column=0, sticky="w")
        name_var = tk.StringVar(value=r.label)
        name_entry = ttk.Entry(frm, textvariable=name_var, width=40)
        name_entry.grid(row=1, column=1, sticky="we", pady=2)
        ttk.Label(frm, text="Notes:").grid(row=2, column=0, sticky="nw")
        notes = tk.Text(frm, width=40, height=4, wrap="word")
        notes.insert("1.0", r.notes)
        notes.grid(row=2, column=1, sticky="we", pady=2)
        ttk.Label(frm, text=f"Detected name: {r.auto_name or '—'}", foreground="#666").grid(
            row=3, column=1, sticky="w")

        def save(_e=None):
            label, text = name_var.get().strip(), notes.get("1.0", "end").strip()
            self.db.set_label(key, label, text)
            for other in self.results.values():
                if other.alive and device_key(other) == key:
                    other.label, other.notes = label, text
                    self._upsert_row(other)
            win.destroy()

        btns = ttk.Frame(frm)
        btns.grid(row=4, column=0, columnspan=2, sticky="e", pady=(10, 0))
        ttk.Button(btns, text="Save", command=save).pack(side="right")
        ttk.Button(btns, text="Cancel", command=win.destroy).pack(side="right", padx=6)
        name_entry.bind("<Return>", save)
        win.bind("<Escape>", lambda e: win.destroy())
        name_entry.focus_set()

    def known_devices(self) -> None:
        if self.db is None:
            messagebox.showinfo("Known devices", "Device history is not available.")
            return
        win = tk.Toplevel(self)
        win.title("Known devices")
        win.geometry("1180x480")
        win.transient(self)
        cols = [("name", "Name", 200), ("status", "Status", 80), ("ip", "Last IP", 110),
                ("mac", "MAC Address", 135), ("vendor", "Manufacturer", 180),
                ("first", "First seen", 145), ("last", "Last seen", 145), ("notes", "Notes", 200)]
        frm = ttk.Frame(win, padding=8)
        frm.pack(fill="both", expand=True)
        info = tk.StringVar()
        ttk.Label(frm, textvariable=info).pack(anchor="w", pady=(0, 6))
        tree = ttk.Treeview(frm, columns=[c[0] for c in cols], show="headings")
        for cid, heading, width in cols:
            tree.heading(cid, text=heading)
            tree.column(cid, width=width, stretch=cid in ("name", "notes", "vendor"))
        tree.tag_configure("down", foreground="#9a9a9a")
        sb = ttk.Scrollbar(frm, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="left", fill="y")

        def load():
            tree.delete(*tree.get_children())
            online = {device_key(r) for r in self.results.values() if r.alive}
            devices = self.db.all()
            for d in devices:
                up = d.key in online
                tree.insert("", "end", iid=d.key, tags=() if up else ("down",), values=[
                    d.label or d.last_name or "—", "Online" if up else "Offline",
                    d.last_ip, d.mac, d.vendor, _fmt_time(d.first_seen),
                    _fmt_time(d.last_seen), d.notes.replace("\n", " ")])
            info.set(f"{len(devices)} devices remembered · {len(online)} online now. "
                     "Devices are recognised by MAC address, so names follow them "
                     "when their IP changes.")

        def rename():
            sel = tree.selection()
            if not sel:
                return
            d = self.db.get(sel[0])
            label = simpledialog.askstring("Rename", "Name for this device:",
                                           initialvalue=d.label or d.last_name, parent=win)
            if label is not None:
                self.db.set_label(d.key, label.strip())
                for r in self.results.values():
                    if r.alive and device_key(r) == d.key:
                        r.label = label.strip()
                        self._upsert_row(r)
                load()

        def forget():
            sel = tree.selection()
            if sel and messagebox.askyesno(
                    "Forget devices", f"Forget {len(sel)} device(s)? They will show as new "
                    "the next time they are seen.", parent=win):
                for key in sel:
                    self.db.forget(key)
                load()

        btns = ttk.Frame(win, padding=(8, 0, 8, 8))
        btns.pack(fill="x")
        ttk.Button(btns, text="Close", command=win.destroy).pack(side="right")
        ttk.Button(btns, text="Forget", command=forget).pack(side="right", padx=6)
        ttk.Button(btns, text="Rename…", command=rename).pack(side="right")
        tree.bind("<Double-1>", lambda e: rename())
        tree.bind("<Delete>", lambda e: forget())
        win.bind("<Escape>", lambda e: win.destroy())
        load()

    def _alert_new(self, devices: list[HostResult]) -> None:
        self.bell()
        win = tk.Toplevel(self)
        win.title("New device on your network")
        win.transient(self)
        frm = ttk.Frame(win, padding=14)
        frm.pack(fill="both", expand=True)
        ttk.Label(frm, text=f"{len(devices)} device(s) not seen before:",
                  font=("TkDefaultFont", 10, "bold")).pack(anchor="w", pady=(0, 8))
        for r in devices[:15]:
            parts = [r.ip, r.name or r.device, r.mac, r.vendor]
            ttk.Label(frm, text="   ".join(p for p in parts if p)).pack(anchor="w")
        if len(devices) > 15:
            ttk.Label(frm, text=f"…and {len(devices) - 15} more").pack(anchor="w")

        def show():
            win.destroy()
            self.tree.selection_set([r.ip for r in devices if self.tree.exists(r.ip)])
            if devices and self.tree.exists(devices[0].ip):
                self.tree.see(devices[0].ip)

        btns = ttk.Frame(frm)
        btns.pack(fill="x", pady=(12, 0))
        ttk.Button(btns, text="OK", command=win.destroy).pack(side="right")
        ttk.Button(btns, text="Show in list", command=show).pack(side="right", padx=6)
        win.bind("<Escape>", lambda e: win.destroy())
        win.attributes("-topmost", True)
        win.after(3000, lambda: win.winfo_exists() and win.attributes("-topmost", False))

    # ------------------------------------------------------------ auto-rescan
    def _schedule_auto_rescan(self) -> None:
        self._cancel_auto_rescan()
        minutes = self.auto_minutes.get()
        if minutes > 0:
            self.next_scan_at = time.monotonic() + minutes * 60
            self.auto_job = self.after(minutes * 60 * 1000, self._auto_rescan)

    def _cancel_auto_rescan(self) -> None:
        if self.auto_job is not None:
            self.after_cancel(self.auto_job)
        self.auto_job, self.next_scan_at = None, None

    def _auto_rescan(self) -> None:
        self.auto_job, self.next_scan_at = None, None
        if not (self.scan_thread and self.scan_thread.is_alive()):
            self.start_scan()

    def _auto_rescan_changed(self) -> None:
        self._save_settings()
        if self.scan_thread and self.scan_thread.is_alive():
            return  # takes effect when the current scan ends
        if self.auto_minutes.get() > 0 and self.results:
            self._schedule_auto_rescan()
        else:
            self._cancel_auto_rescan()
        self._tick(reschedule=False)

    def _tick(self, reschedule: bool = True) -> None:
        if self.next_scan_at is not None:
            left = max(0, int(self.next_scan_at - time.monotonic()))
            self.progress_text = f"Next scan in {left // 60}:{left % 60:02d}"
        else:
            self.progress_text = ""
        alive = sum(r.alive for r in self.results.values())
        shown = len(self.tree.get_children())
        extra = f" · {self.progress_text}" if self.progress_text else ""
        self.count_var.set(f"{alive} online · {shown} shown{extra}")
        if reschedule:
            self.after(1000, self._tick)

    def set_snmp_community(self) -> None:
        value = simpledialog.askstring(
            "SNMP community", "SNMP community string (read-only). Most devices use 'public':",
            initialvalue=self.snmp_community, parent=self)
        if value:
            self.snmp_community = value.strip()
            self._save_settings()

    # ---------------------------------------------------------------- columns
    def _apply_columns(self) -> None:
        self.tree["displaycolumns"] = [c[0] for c in COLUMNS if c[0] not in self.hidden_cols]

    def _columns_changed(self) -> None:
        self.hidden_cols = {cid for cid, var in self.col_vars.items() if not var.get()}
        self._apply_columns()
        self._save_settings()

    def export(self) -> None:
        rows = [self.results[i] for i in self.tree.get_children() if i in self.results]
        if not rows:
            messagebox.showinfo("Export", "Nothing to export yet.")
            return
        path = filedialog.asksaveasfilename(
            parent=self, defaultextension=".csv",
            initialfile=time.strftime("netscan-%Y%m%d-%H%M"),
            filetypes=[("CSV", "*.csv"), ("HTML report", "*.html"), ("JSON", "*.json")])
        if path:
            self._try(lambda: export(rows, path))
            self.status_var.set(f"Exported {len(rows)} rows to {path}")

    def update_vendors(self) -> None:
        self.status_var.set("Downloading MAC vendor database…")

        def work():
            try:
                self.events.put(("vendors", update_oui_db()))
            except Exception as e:
                self.events.put(("error", f"Vendor database download failed: {e}"))

        threading.Thread(target=work, daemon=True).start()

    def _vendors_updated(self, n: int) -> None:
        from .core import vendor_for
        for r in self.results.values():
            r.vendor = vendor_for(r.mac)
        self.refresh_table()
        self.status_var.set(f"Vendor database updated: {n:,} manufacturers.")

    def use_local_network(self) -> None:
        self.range_var.set(default_range())

    def _fill_networks(self) -> None:
        nets = [str(n) for n in local_networks()]
        hist = [h for h in self.settings.get("history", []) if h not in nets]
        self.range_entry.configure(values=nets + hist)

    def help_ranges(self) -> None:
        messagebox.showinfo("Range syntax", (
            "Combine any of these, separated by commas or spaces:\n\n"
            "  192.168.1.0/24            CIDR subnet\n"
            "  192.168.1.1-254           last-octet range\n"
            "  10.0.0.1-10.0.3.255       full range\n"
            "  192.168.1.7               single address\n"
            "  printer.lan               hostname\n\n"
            "Ports: 22,80,443,8000-8100\n\n"
            "Tips: Enter/F5 starts or stops a scan, double-click a row for details, "
            "right-click for actions, F2 renames a device, Ctrl+K lists known devices, "
            "Ctrl+F filters.\n\n"
            "★ New marks devices seen for the first time. Turn on Options → Auto-rescan "
            "to keep watching your network."))

    # ------------------------------------------------------------- settings
    def _load_settings(self) -> dict:
        try:
            return json.loads(SETTINGS_FILE.read_text())
        except (OSError, ValueError):
            return {}

    def _save_settings(self) -> None:
        rng = self.range_var.get().strip()
        hist = [rng] + [h for h in self.settings.get("history", []) if h != rng]
        try:
            threads, timeout = int(self.threads_var.get()), int(self.timeout_var.get())
        except (tk.TclError, ValueError):
            threads, timeout = 64, 1000
        self.settings.update({
            "range": rng, "ports": self.ports_var.get(), "threads": threads,
            "timeout": timeout, "show_dead": self.show_dead.get(),
            "ping": self.opt_ping.get(), "dns": self.opt_dns.get(),
            "netbios": self.opt_netbios.get(), "mdns": self.opt_mdns.get(), "http": self.opt_http.get(),
            "upnp": self.opt_upnp.get(), "snmp": self.opt_snmp.get(),
            "snmp_community": self.snmp_community, "banners": self.opt_banners.get(),
            "arp_requests": self.opt_arp.get(), "auto_rescan": self.auto_minutes.get(),
            "alert_new": self.opt_alert.get(), "hidden_columns": sorted(self.hidden_cols),
            "history": hist[:10]})
        try:
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            SETTINGS_FILE.write_text(json.dumps(self.settings, indent=2))
        except OSError:
            pass

    def on_close(self) -> None:
        if self.scanner:
            self.scanner.stop()
        self._cancel_auto_rescan()
        self._save_settings()
        if self.db is not None:
            self.db.close()
        self.destroy()


def main() -> None:
    if IS_WIN:
        try:  # crisp text on high-DPI displays
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    App().mainloop()


if __name__ == "__main__":
    main()

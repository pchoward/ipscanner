"""Command-line interface: python -m netscan 192.168.1.0/24 [options]"""
from __future__ import annotations

import argparse
import sys
import threading
import time

from . import __version__
from .core import (DEFAULT_PORTS, OUI_CACHE, ScanOptions, Scanner, default_range, export,
                   local_networks, parse_ports, parse_targets, update_oui_db, wake_on_lan)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="netscan",
        description="Fast network scanner: finds devices, names, MACs, vendors and open ports.",
        epilog="Run without arguments to open the graphical interface.")
    p.add_argument("targets", nargs="*",
                   help="IPs/ranges: 192.168.1.0/24, 10.0.0.1-50, 10.0.0.1-10.0.1.255, host.lan "
                        "(default: your local network)")
    p.add_argument("-p", "--ports", default=",".join(map(str, DEFAULT_PORTS)),
                   help="ports to scan, e.g. 22,80,8000-8100 (default: common ports)")
    p.add_argument("-t", "--threads", type=int, default=64, help="parallel hosts (default 64)")
    p.add_argument("-T", "--timeout", type=int, default=1000, help="timeout in ms (default 1000)")
    p.add_argument("-a", "--all", action="store_true", help="also list hosts that are down")
    p.add_argument("--no-ping", action="store_true", help="skip ICMP, use TCP/ARP only")
    p.add_argument("--no-dns", action="store_true", help="skip reverse DNS")
    p.add_argument("--no-netbios", action="store_true", help="skip NetBIOS name queries")
    p.add_argument("--no-mdns", action="store_true", help="skip Bonjour/mDNS name queries")
    p.add_argument("--no-http", action="store_true", help="skip fetching web page titles")
    p.add_argument("--no-upnp", action="store_true", help="skip UPnP device discovery")
    p.add_argument("--no-snmp", action="store_true", help="skip SNMP queries")
    p.add_argument("--community", default="public", help="SNMP community (default: public)")
    p.add_argument("--no-banners", action="store_true", help="skip service version banners")
    p.add_argument("--no-arp", action="store_true",
                   help="Windows: don't send ARP requests to find silent devices")
    p.add_argument("--no-history", action="store_true",
                   help="don't record devices in the history database")
    p.add_argument("-w", "--watch", type=float, metavar="MIN",
                   help="rescan every MIN minutes and report devices that join or leave")
    p.add_argument("-o", "--output", help="save results (.csv, .json or .html)")
    p.add_argument("--gui", action="store_true", help="open the graphical interface")
    p.add_argument("--list-networks", action="store_true", help="show detected local networks")
    p.add_argument("--update-vendors", action="store_true",
                   help="download the IEEE MAC vendor database (~3 MB)")
    p.add_argument("--wol", metavar="MAC", help="send a Wake-on-LAN packet to MAC and exit")
    p.add_argument("--version", action="version", version=f"netscan {__version__}")
    return p


def _row(cols, widths):
    return "  ".join(str(c)[:w].ljust(w) for c, w in zip(cols, widths)).rstrip()


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.gui:
        from .gui import main as gui_main
        gui_main()
        return 0
    if args.list_networks:
        for net in local_networks():
            print(net)
        return 0
    if args.update_vendors:
        print("Downloading IEEE OUI database...", flush=True)
        try:
            n = update_oui_db()
        except Exception as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        print(f"Saved {n} vendors.")
        return 0
    if args.wol:
        wake_on_lan(args.wol)
        print(f"Magic packet sent to {args.wol}")
        return 0

    try:
        targets = parse_targets(" ".join(args.targets) or default_range())
        ports = parse_ports(args.ports) if args.ports.strip() else []
    except (ValueError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    opts = ScanOptions(ports=ports, threads=args.threads, timeout_ms=args.timeout,
                       use_ping=not args.no_ping, resolve_names=not args.no_dns,
                       netbios=not args.no_netbios, mdns=not args.no_mdns,
                       http_titles=not args.no_http, upnp=not args.no_upnp,
                       snmp=not args.no_snmp, snmp_community=args.community,
                       banners=not args.no_banners, arp_requests=not args.no_arp)
    db = None
    if not args.no_history:
        try:
            from .devices import DeviceDB
            db = DeviceDB()
        except Exception as e:
            print(f"warning: device history unavailable ({e})", file=sys.stderr)

    if not args.watch:
        results = _scan(targets, opts, db, args)
        if results is None:
            return 130
        alive = [r for r in results if r.alive]
        if alive and not OUI_CACHE.exists():
            print("Tip: run 'netscan --update-vendors' once to show device manufacturers.",
                  file=sys.stderr)
        if args.output:
            export(results if args.all else alive, args.output)
            print(f"Saved to {args.output}", file=sys.stderr)
        return 0

    # --watch: keep scanning and report changes
    from .devices import device_key
    previous: dict[str, object] | None = None
    try:
        while True:
            results = _scan(targets, opts, db, args, quiet=previous is not None)
            if results is None:
                return 130
            current = {device_key(r): r for r in results if r.alive}
            stamp = time.strftime("%H:%M:%S")
            if previous is not None:
                for key, r in current.items():
                    if key not in previous:
                        tag = "NEW DEVICE" if r.is_new else "joined"
                        print(f"[{stamp}] {tag:10} {_describe(r)}", flush=True)
                        if r.is_new:
                            sys.stderr.write("\a")
                for key, r in previous.items():
                    if key not in current:
                        print(f"[{stamp}] {'left':10} {_describe(r)}", flush=True)
                print(f"[{stamp}] {len(current)} online", file=sys.stderr)
            previous = current
            time.sleep(max(0.5, args.watch) * 60)
    except KeyboardInterrupt:
        print("\nStopped.", file=sys.stderr)
        return 0


def _describe(r) -> str:
    parts = [r.ip, r.name, r.device, r.mac, r.vendor]
    return "  ".join(p for p in parts if p)


def _scan(targets, opts, db, args, quiet: bool = False):
    """Run one scan, record history, print the table. Returns results or None."""
    tty = sys.stderr.isatty()
    lock = threading.Lock()
    started = time.time()
    baseline = db is not None and db.count() == 0
    if not quiet:
        print(f"Scanning {len(targets)} address(es), {len(opts.ports)} port(s)...",
              file=sys.stderr)

    def on_progress(done, total):
        if tty and not quiet:
            with lock:
                sys.stderr.write(f"\r  {done}/{total} ({done * 100 // total}%)")
                sys.stderr.flush()

    t0 = time.monotonic()
    try:
        results = Scanner(targets, opts, None, on_progress).run()
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return None
    if tty and not quiet:
        sys.stderr.write("\r\033[K")
    if db is not None:
        for r in results:
            db.record(r, started, baseline)
    if quiet:
        return results

    widths = [15, 24, 28, 17, 22, 7, 16, 44]
    header = ["IP", "Name", "Device", "MAC", "Vendor", "Ping", "OS guess", "Open ports"]
    print(_row(header, widths))
    print("-" * (sum(widths) + 2 * (len(widths) - 1)))
    for r in results:
        if r.alive:
            rtt = "" if r.rtt_ms is None else f"{r.rtt_ms:g}ms"
            name = ("* " if r.is_new else "") + (r.name or "-")
            print(_row([r.ip, name, r.device or "-", r.mac or "-", r.vendor or "-", rtt,
                        r.os_guess, r.ports_text], widths))
        elif args.all:
            print(_row([r.ip, "(down)"], widths))
    alive = [r for r in results if r.alive]
    new = [r for r in alive if r.is_new]
    print(f"\n{len(alive)} host(s) up out of {len(targets)} scanned "
          f"in {time.monotonic() - t0:.1f}s", file=sys.stderr)
    if new:
        print(f"{len(new)} new device(s), marked with *", file=sys.stderr)
    elif baseline and alive:
        print("Devices saved to history; new ones will be marked with * next time.",
              file=sys.stderr)
    return results


if __name__ == "__main__":
    sys.exit(main())

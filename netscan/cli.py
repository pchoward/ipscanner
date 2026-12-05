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
                       netbios=not args.no_netbios, mdns=not args.no_mdns, http_titles=not args.no_http)

    widths = [15, 28, 17, 24, 7, 16, 40]
    header = ["IP", "Name", "MAC", "Vendor", "Ping", "OS guess", "Open ports"]
    tty = sys.stderr.isatty()
    print_lock = threading.Lock()
    print(f"Scanning {len(targets)} address(es), {len(ports)} port(s)...", file=sys.stderr)
    print(_row(header, widths))
    print("-" * (sum(widths) + 2 * (len(widths) - 1)))

    def on_result(r):
        if not (r.alive or args.all):
            return
        rtt = "" if r.rtt_ms is None else f"{r.rtt_ms:g}ms"
        line = _row([r.ip, r.name or "-", r.mac or "-", r.vendor or "-", rtt,
                     r.os_guess, r.ports_text], widths)
        if not r.alive:
            line = _row([r.ip, "(down)"], widths)
        with print_lock:
            if tty:
                sys.stderr.write("\r\033[K")
            print(line, flush=True)

    def on_progress(done, total):
        if tty:
            with print_lock:
                sys.stderr.write(f"\r  {done}/{total} ({done * 100 // total}%)")
                sys.stderr.flush()

    start = time.monotonic()
    scanner = Scanner(targets, opts, on_result, on_progress)
    try:
        results = scanner.run()
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130
    if tty:
        sys.stderr.write("\r\033[K")
    alive = [r for r in results if r.alive]
    print(f"\n{len(alive)} host(s) up out of {len(targets)} scanned "
          f"in {time.monotonic() - start:.1f}s", file=sys.stderr)

    if alive and not OUI_CACHE.exists():
        print("Tip: run 'netscan --update-vendors' once to show device manufacturers.",
              file=sys.stderr)
    if args.output:
        export(results if args.all else alive, args.output)
        print(f"Saved to {args.output}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

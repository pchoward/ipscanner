# NetScan

A fast, free network scanner in the spirit of **Advanced IP Scanner** and **Angry IP Scanner**.
It runs on Windows, macOS and Linux, has a desktop GUI and a command-line mode, and needs
**no third-party packages**: only Python 3.8+ with its standard library.

## Features

| | |
|---|---|
| **Host discovery** | ICMP ping, parallel TCP probes (a "connection refused" reply also counts as a live host) and the ARP cache, so firewalled Windows PCs on your LAN still show up |
| **Names** | Reverse DNS, Bonjour/mDNS names (iPhones, Macs, printers, Linux), and NetBIOS names plus the workgroup for Windows/Samba machines |
| **MAC and manufacturer** | MAC from ARP or NetBIOS; vendor from the IEEE registry (offered on first launch, or Tools → Update MAC vendor database); flags randomized/private MACs |
| **Port scan** | Any list or range of ports, all scanned at once per host with non-blocking sockets |
| **Web titles** | Reads the `<title>` of web pages on HTTP(S) ports, so routers, NAS boxes and printers are easy to spot |
| **OS guess** | Based on the TTL and the open ports |
| **Actions** (right-click) | Open HTTP/HTTPS, browse SMB shares, RDP, SSH, continuous ping, traceroute, Wake-on-LAN, rescan, copy IP/name/MAC |
| **Table** | Live results, click a header to sort, filter box (Ctrl+F), show/hide offline hosts, double-click for details |
| **Export** | CSV, JSON or an HTML report |
| **Remembers** | Your last range, ports and options, plus range history (`~/.netscan/settings.json`) |

## Run it

```bash
python -m netscan
```

With no arguments, the GUI opens. On Windows you can also double-click `netscan.pyw`.
The range box is pre-filled with your local subnet. Press **Enter** or **Scan**.

### Command line

```bash
python -m netscan                          # GUI
python -m netscan 192.168.1.0/24           # scan a subnet, print live hosts
python -m netscan 10.0.0.1-50 -p 22,80,443,8000-8100 -o hosts.html
python -m netscan 192.168.1.0/24 -a -o all.csv     # include offline hosts
python -m netscan --list-networks          # show detected local networks
python -m netscan --update-vendors         # download the IEEE MAC vendor list (~3 MB)
python -m netscan --wol AA:BB:CC:DD:EE:FF  # Wake-on-LAN
python -m netscan --help
```

You can combine ranges: `192.168.1.0/24, 10.0.0.1-10.0.3.255, 172.16.0.5, nas.lan`.

### Install as commands (optional)

```bash
pip install .
```

That gives you `netscan` (CLI) and `netscan-gui` (GUI).

### Download a ready-made .exe / app

Every push builds Windows, macOS and Linux versions on GitHub Actions. Open the
repository's **Actions** tab, click the latest *Build executables* run, and download
`NetScan-windows` (or `-macos` / `-linux`) under **Artifacts**. Push a tag such as `v1.0.0`
to publish them as a GitHub Release.

Each download contains `NetScan` (the GUI) and `netscan-cli` (the command line).
Windows SmartScreen may warn that the app is unsigned: click *More info → Run anyway*.

### Build a standalone .exe / app yourself (optional)

```bash
pip install pyinstaller
```

```bash
pyinstaller --onefile --windowed --name NetScan netscan.pyw
```

The program ends up in `dist/`. Build on each OS you want to ship to.

## Notes

- **Linux:** the GUI needs Tkinter (`sudo apt install python3-tk` on Debian/Ubuntu). Ping
  uses the system `ping` command, so you don't need root.
- **macOS:** the python.org installer includes Tkinter. If you use Homebrew Python, also
  run `brew install python-tk`.
- **MACs and vendors** are only visible for hosts on your own subnet (that's how ARP works).
  For best results, run Tools → *Update MAC vendor database* once. Without it, only a few
  built-in vendors are recognised (VMware, VirtualBox, Raspberry Pi, and so on).
- **Speed:** a /24 takes about 5–10 s with the defaults. Raise the thread count for big
  ranges, or lower the timeout on fast LANs.
- Only scan networks you own or are allowed to scan.

## Layout

```
netscan/core.py   scanning engine (discovery, ports, ARP, NetBIOS, DNS, vendors, export)
netscan/gui.py    Tkinter desktop app
netscan/cli.py    command-line interface
```

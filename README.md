# NetScan

A fast, free network scanner in the spirit of **Advanced IP Scanner** and **Angry IP Scanner**.
It runs on Windows, macOS and Linux, has a desktop GUI and a command-line mode, and needs
**no third-party packages**: only Python 3.8+ with its standard library.

## Features

| | |
|---|---|
| **Host discovery** | ICMP ping, parallel TCP probes (a "connection refused" reply also counts as a live host), the ARP cache, and on Windows direct ARP requests, so firewalled PCs and quiet IoT devices on your LAN still show up |
| **Names** | Reverse DNS, Bonjour/mDNS names (iPhones, Macs, printers, Linux), NetBIOS names plus the workgroup for Windows/Samba machines, UPnP friendly names and SNMP system names |
| **What the device is** | UPnP discovery: smart TVs, streamers, consoles, routers and media servers report their name and model ("Living Room TV (M55Q7-J01)"). SNMP: routers, switches, printers and NAS boxes report their description, location and uptime |
| **MAC and manufacturer** | MAC from ARP or NetBIOS; vendor from the IEEE registry (offered on first launch, or Tools → Update MAC vendor database); flags randomized/private MACs |
| **Ports and services** | Any list or range of ports, scanned at once per host; service versions read from the banner ("22/SSH (OpenSSH 9.6p1 Ubuntu)", MySQL, FTP, mail, VNC) and web server headers |
| **OS guess** | From SNMP, UPnP and service banners when available, otherwise TTL and open ports |
| **Device history** | Every device is remembered by MAC address (`~/.netscan/devices.db`). Rename devices and add notes (F2); names follow a device when its IP changes. Tools → Known devices (Ctrl+K) lists everything ever seen, online or not |
| **New-device alerts** | Devices seen for the first time are highlighted ★ New. Turn on Options → Auto-rescan (every 1–60 minutes) and NetScan pops up an alert when something new joins |
| **Actions** (right-click) | Rename, open HTTP/HTTPS, browse SMB shares, RDP, SSH, continuous ping, traceroute, Wake-on-LAN, rescan, copy IP/name/MAC |
| **Table** | Live results, click a header to sort, filter box (Ctrl+F), show/hide offline hosts, choose columns (View → Columns), double-click for full details |
| **Export** | CSV, JSON or an HTML report |
| **Remembers** | Your last range, ports, options and columns, plus range history (`~/.netscan/settings.json`) |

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
python -m netscan --watch 5               # rescan every 5 minutes, report new devices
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
- **SNMP** uses the read-only community `public` by default; change it under Options → SNMP
  community. NetScan only reads, it never changes device settings.
- Only scan networks you own or are allowed to scan.

## Layout

```
netscan/core.py       scanning engine (ping, ports, ARP, NetBIOS, DNS, mDNS, vendors, export)
netscan/discovery.py  UPnP/SSDP, SNMP, service banners, Windows ARP requests
netscan/devices.py    device history (SQLite)
netscan/gui.py        Tkinter desktop app
netscan/cli.py        command-line interface
tests/                python -m unittest discover -s tests
```

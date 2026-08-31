# IPNetScan — LAN IP Alive-Scanning Tool

![version](https://img.shields.io/badge/version-1.4.1-blue)
![license](https://img.shields.io/badge/license-MIT-green)
![platform](https://img.shields.io/badge/platform-Windows-0078D4)
![language](https://img.shields.io/badge/language-C%2B%2B%20%2F%20Qt-orange)

A LAN IP alive-scanning tool built with C++ / Qt, inspired by nmap's probing
principles and SoftPerfect NetScan's interaction model, aimed at operations
scenarios: **quickly find out which IPs in a segment are online and what
devices they are**.

> ⚠️ **Usage & Disclaimer**: This tool is only for networks **you have
> legitimate administrative permission to manage**. Comply with applicable
> laws and regulations; do not scan unauthorized networks. Users bear all
> legal and compliance responsibilities arising from misuse.

## UI Preview

![IPNetScan scan UI](docs/screenshot.png)

## Overview

IPNetScan is an alive-scanner for routine O&M inspections. It packages nmap's
probing ideas (ICMP + ARP dual-channel detection, an embedded OUI vendor
database, service fingerprinting) into a **ready-to-use GUI**, so you can map
a segment in seconds without memorizing CLI flags:

- Which IPs are alive, which are idle (with an occupancy heatmap)
- Hostname, MAC, vendor, OS of each device
- Which ports are open and what services run

You can scan / sort / filter / export CSV from the GUI, or use the bundled
`netscan-cli` to output tables / JSON / CSV straight into inspection scripts.
Right-click any host to edit its MAC and remark, accumulating device-asset
info across scans.

## Table of Contents

- [Core Features](#core-features)
- [IPv6 Discovery](#ipv6-discovery)
- [Cross-Subnet MAC Completion (SNMP)](#cross-subnet-mac-completion-snmp)
- [Target Syntax](#target-syntax)
- [Build](#build)
- [CLI Usage](#cli-usage)
- [Architecture](#architecture)
- [Data Sources](#data-sources)
- [License](#license)

## Core Features

- **Dual-channel liveness detection** (nmap-style)
  - ICMP echo sweep (native Windows `IcmpSendEcho`, **no admin rights required**)
  - ARP-table merge: Windows Firewall drops inbound ICMP by default, but
    same-segment communication always leaves ARP records, so hosts that are
    "un-pingable but actually online" are still discovered; for ICMP-alive
    hosts with no ARP record, a short ping is sent to trigger ARP resolution
    and then merged
- **Host attribute enrichment**: hostname (reverse DNS + NetBIOS), MAC,
  vendor (embedded nmap official mac-prefixes DB, 52,085 entries), OS type
  (inferred from TTL + ports + NetBIOS suffix), TTL, latency, open-port probe
- **Scale-friendly**: QThreadPool parallel sweep (default 64 threads, up to
  512), a /24 segment finishes in seconds, up to /18 (262,144 addresses)
- **NetScan-style UI**: one-click NIC scan, live progress, sortable/filterable
  alive grid, right-click copy / ping, CSV export (Excel-friendly)
- **Miss resweep**: un-alive IPs are automatically retried for several rounds
  (default 2, configurable 0–5) to reduce miss rate from single-packet loss
- **Device remarks**: right-click any host to edit its MAC and remark; remarks
  are stably associated by MAC and preserved across scans (IP fallback when no
  MAC), the remark column supports double-click editing
- **Bundled CLI** (`netscan-cli`): table / JSON / CSV output for scripted
  inspection
- **IPv6 discovery**: an IPv6 subnet has 2^64 addresses — scanning the whole
  range like IPv4 is infeasible. Instead it uses a "discover" paradigm: NDP
  neighbor cache (zero traffic) plus multicast ICMPv6 (`ff02::1`, one packet
  elicits replies from every on-link host) run concurrently, quickly listing
  alive IPv6 hosts and their MAC (see [IPv6 Discovery](#ipv6-discovery))

## IPv6 Discovery

An IPv6 `/64` subnet has 2^64 addresses; reusing IPv4's "scan the whole segment"
approach is completely infeasible (even at 1 billion packets/sec it would take
~584 years). So IPv6 uses a **"discover" rather than "sweep"** paradigm, via
two **extremely low-traffic** paths:

- **NDP neighbor cache (zero traffic)**: reads the local IPv6 neighbor table
  `GetIpNetTable2(AF_INET6)`, equivalent to IPv4's ARP table, directly yielding
  `IPv6 + MAC + interface index`, **sends no packets at all**, the safest.
- **Multicast ICMPv6 (one packet discovers every on-link host)**: sends one
  echo request to `ff02::1` (all nodes on the link-local scope); every on-link
  host replies individually; on Windows `Icmp6SendEcho2` + `Icmp6ParseReplies`
  collect multiple replies.

Key constraint: ICMPv6 must explicitly specify a **source address**, and for
link-local targets must carry the correct `sin6_scope_id` (interface index),
otherwise the packet fails outright — unlike IPv4. This module only "discovers
alive IPv6 hosts" and **does not touch any IPv4 path**, avoiding regression risk.

Enable via CLI: add `--ipv6` (target may be empty, auto-discovers all local
IPv6 interfaces); `--ipv6-mode ndp|multicast|both` (default `both`, does both).
JSON output adds `ipv6Hosts` / `ipv6Alive` fields for automation.

> Note: IPv6 discovery is currently a **Windows-only implementation** (depends
> on `GetIpNetTable2` and `Icmp6SendEcho2`).

## Cross-Subnet MAC Completion (SNMP)

ARP is a layer-2 protocol — **the local ARP table can only resolve MACs within
the local broadcast domain (same segment)**. Therefore when scanning across
subnets (e.g. from `192.168.80.x` to `192.168.53.x`), the local ARP can never
get the peer segment's MAC — this is a fundamental TCP/IP limitation, not a
tool bug.

The only reliable way to get cross-subnet MACs is to **query the core L3
switch's ARP table via SNMP** (`ipNetToMediaTable`). The tool has this built in:

- **Auto-discovery**: during a scan it automatically adds the **local default
  gateway** to SNMP candidates (the core L3 switch is almost always the default
  gateway and holds ARP tables for all VLANs), and additionally tries the
  target segment's `.1` / `.254` and any "network-device-like" host with
  TTL ≥ 250 discovered during scanning.
- **Community**: by default tries `public` / `private` in order; if your company
  changed the community, fill it in the GUI's "SNMP community" box, or use
  `--snmp-community <community>` on the CLI.
- **Manual core switch**: if auto-discovery still can't get it, use the GUI
  "SNMP server" box or CLI `--snmp-server <mgmt-IP>` to specify the core /
  aggregation switch management IP directly.

Prerequisite: the core switch must have SNMP enabled (UDP 161) and be routable
from this host; otherwise cross-subnet MACs cannot be completed (only those
within the local segment are available).

## Target Syntax

| Form | Meaning |
|------|---------|
| `192.168.1.0/24` | CIDR segment |
| `10.0.0.1-10.0.0.254` | Full range |
| `10.0.0.1-254` | Tail shorthand |
| `192.168.1.1` | Single IP |

Multiple targets separated by comma or space, may be mixed.

## Build

Dependencies: Qt 6 (or Qt 5) + MinGW / MSVC + CMake ≥ 3.16.

```
build.bat          (Windows, works out-of-the-box when Qt is installed at D:\Qt)
```

Or manually:

```
cmake -G Ninja -B build -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_PREFIX_PATH=D:/Qt/6.8.2/mingw_64 \
      -DCMAKE_C_COMPILER=D:/Qt/Tools/mingw1310_64/bin/gcc.exe \
      -DCMAKE_CXX_COMPILER=D:/Qt/Tools/mingw1310_64/bin/g++.exe
cmake --build build
```

Artifacts: `build/IPNetScan.exe` (GUI), `build/netscan-cli.exe` (CLI).

## CLI Usage

```
netscan-cli [options] <target...>

  --timeout <ms>        ICMP timeout (default 300)
  --threads <n>         concurrent threads (default 64)
  --retries <n>         miss-resweep rounds (default 2, 0 = single round)
  --no-arp              skip ARP merge
  --no-dns              skip reverse DNS
  --no-netbios          skip NetBIOS probe (UDP 137)
  --no-snmp             skip SNMP gateway ARP query (cross-subnet MAC)
  --snmp-community <c>  SNMP community (default auto-try public)
  --snmp-server <ip>    manually specify SNMP server (core switch mgmt IP)
  --ports <list>        TCP port probe, e.g. 80,443,3389
  --port-timeout <ms>   port probe timeout (default 300)
  --csv <file>          export CSV (UTF-8 BOM)
  --json                output result as JSON
  --progress            progress to stderr
  --ipv6                enable IPv6 discovery (NDP neighbor cache + multicast ICMPv6)
  --ipv6-mode <mode>    ndp (zero-traffic read neighbor cache) / multicast (multicast probe) / both (default)
```

Examples:

```
netscan-cli 192.168.1.0/24
netscan-cli --json --ports 80,443,3389 10.0.0.1-254
netscan-cli --csv out.csv 172.16.0.0/22
netscan-cli --ipv6                                  # IPv6 discovery only (target may be empty)
netscan-cli --ipv6 --ipv6-mode ndp 192.168.1.0/24   # IPv4 + IPv6 in parallel
```

## Architecture

```
src/
├── core/                    pure logic layer (reusable by CLI standalone)
│   ├── SubnetUtils          target parsing (CIDR/range/shorthand)
│   ├── PingTask             ICMP sweep + enrichment task (QRunnable)
│   ├── ArpCache             system ARP table snapshot (Windows/Linux)
│   ├── MacVendor            OUI vendor match (9/8/7/6-bit prefix descending)
│   ├── Ipv6Discovery        IPv6 discovery (NDP neighbor cache + multicast ICMPv6)
│   └── ScanEngine           three-stage orchestration + concurrency/cancel control
└── ui/
    ├── HostTableModel       result grid model (IP-ordered + numeric sort role)
    └── MainWindow           main window (NetScan-style layout)
```

Three-stage scan flow:

1. **Parallel ICMP sweep** — shared atomic cursor dispatches IPs, results back
   to main thread via queued signal
2. **ARP snapshot merge** — fill MAC/vendor, discover firewall-blocked hosts
3. **Alive-host enrichment** — worker thread does reverse DNS + port probe

Cancellation & isolation: each scan has an independent `runId` generation +
independent atomic cursor/abort flag; stop ends immediately with partial
results, late results discarded by generation.

## Data Sources

- MAC vendor prefixes: [nmap/nmap `nmap-mac-prefixes`](https://github.com/nmap/nmap)
  (cleanup script `tools/clean_prefixes.py`, unified tab-separated)

## License

[MIT License](LICENSE) © 2026 yfyfyfy200121

This tool is only for networks you have administrative permission for. Comply
with applicable laws and regulations; do not use it to scan unauthorized networks.

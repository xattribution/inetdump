# inetdump

A fast, dependency‑free Linux network inspection tool written in Go. It performs active connection discovery directly via `/proc`, maps connections to processes and parent processes, performs geolocation of remote IPs, and supports background/timed sampling with CSV export.

Designed for incident response, monitoring, and threat‑hunting on Linux hosts.

---

## Features

* Active connection scanning via `/proc/net/{tcp,udp,...}` (no `ss`, `netstat`, or `lsof` required)
* Maps socket → PID → process name → parent process
* Displays process uptime and parent process uptime
* Public vs. private IP classification
* Geolocation of public IPs using `ip-api.com`
* Reads IP targets from:

  * Command arguments
  * Comma‑separated lists
  * Files (`-f`)
  * Active connections (`-a`)
* CSV export with timestamped rows
* Continuous modes:

  * **Daemon** (`-D`) — snapshot every 60 seconds
  * **Watch** (`-W N`) — snapshot every N seconds
  * **Timed background mode** (`-b`) — quiet logging only to CSV
* Order‑agnostic flags and short/long aliases
* Optional **parent process tracing** (`-P`)

---

## Installation

```bash
go build -o inetdump inetdump.go
```

Place the resulting `inetdump` binary somewhere in your `$PATH` if desired.

---

## Basic Usage

### Geolocate a public IP

```bash
inetdump 1.1.1.1
```

### Show active remote IPs

```bash
inetdump -a
```

### Verbose output

```bash
inetdump -av
```

### Include parent process details

```bash
inetdump -aP
```

### Load from file

```bash
inetdump -f ips.txt
```

---

## CSV Export

Write results to a CSV file:

```bash
inetdump -a -e out.csv
```

CSV columns:

```
timestamp, ip, type, reverse, asn, org, isp,
country, region, city, zip, lat, lon, timezone
```

---

## Continuous Monitoring

### Daemon mode (60‑second intervals)

```bash
inetdump -Da
```

### Watch mode (N‑second intervals)

```bash
inetdump -aW 5
```

---

## Timed Background Mode

Runs quietly with no stdout output — only writes CSV rows. Requires `-e`.

```bash
inetdump -a -b 10s -e inetdump.csv
```

For longer unattended runs:

```bash
inetdump -aP -W 5 -b 10m -e watch.csv &
```

The parent process exits immediately; the background worker appends rows for the duration.

---

## Flag Reference

```
-f, -file FILE       Load IPs from file
-a, -active          Scan active connections
-p, -public-only     Only show public IPs
-L, -private-only    Only show private IPs
-e, -export FILE     Export results to CSV
-v, -verbose         Extended output
-s, -simple          Simple output (default)
-P, -parents         Include parent process info
-D                   Daemon mode (60s interval)
-W N                 Watch mode every N seconds
-b DUR               Timed sampling mode (requires -e)
```

Short‑flag clusters like `-avP` are supported.

---

## Why inetdump?

* Works on minimal Linux systems
* Depends only on Go and `/proc`
* Fast and lightweight
* Sub‑second active connection parsing
* Clean CSV output for long‑running monitoring
* Excellent for IR, logging, and network forensics

---

## Roadmap

Planned enhancements:

* IPv6 connection support
* Optional JSON output
* Threat‑enrichment plugin interface
* Live TUI mode
* Windows/macOS builds (process mapping logic will differ)

---

## AI Assistance Notice

This project was developed with the assistance of AI-driven tooling. While every effort is made to ensure correctness and reliability, users **must validate behavior and output before relying on inetdump** in production, monitoring pipelines, or security workflows.

Use at your own discretion.

---

## License

MIT

---

## Contributions

Pull requests are welcome. Submit issues for feature requests or bug reports.

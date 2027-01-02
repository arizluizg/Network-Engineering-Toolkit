<p align="left">
  <img src="public/static/logo.png" alt="ALG NetKit Logo" width="56" />
</p>

# Network Engineering Toolkit

A modular **Python (Flask) + JavaScript** web workbench and CLI for Network Engineering fundamentals: **IPv4 CIDR Subnet Calculation**, **Equal Subnet Splitting**, **VLSM Allocation Planning**, and **Multi-Threaded TCP Port Scanning**.

Built using explicit 32-bit bitwise arithmetic (`AND`, `OR`, `NOT`, bit shifts) so every subnet boundary, wildcard mask, and host calculation is transparent, verifiable, and easy to inspect bit by bit.

---

## Features

### 1. IPv4 Subnet & CIDR Calculator
- Accepts flexible inputs: CIDR (`192.168.1.10/24`), IP + dotted subnet mask (`192.168.1.10 255.255.255.0`), or live `/0`–`/32` prefix slider.
- Computes **Network Address**, **Broadcast Address**, **Usable Host Range**, **Subnet Mask**, **Wildcard Mask** (for ACLs/OSPF), **Total IPs**, **Usable Hosts**, **IP Class**, **RFC Scope** (RFC 1918 Private, CGNAT, Loopback, APIPA, Multicast, Public), and Hex/32-bit Integer forms.
- Properly handles edge cases including **RFC 3021 `/31` point-to-point links** (2 usable hosts) and **`/32` host routes** (1 usable host).
- Includes a color-coded **32-Bit Binary Visualizer** separating Network Bits from Host Bits, a **Step-by-Step Bitwise Math Breakdown**, and an **IP Membership Checker**.

### 2. Equal Subnet Splitter & VLSM Planner
- **VLSM Planner**: Automatically sorts subnet requirements largest-first, allocates optimal non-overlapping prefixes, visualizes address-space utilization, summarizes remaining unallocated space into minimal CIDR blocks, supports an optional **RFC 3021 (`/31` & `/32`)** toggle, and exports plans to CSV.
- **Equal Subnet Splitter**: Splits any parent CIDR block into equal child subnets by target prefix or subnet count, with CSV export.

### 3. Multi-Threaded TCP Port Scanner
- Concurrent TCP connect scanner (`ThreadPoolExecutor` + `socket.connect_ex`) with configurable per-port timeout and worker concurrency.
- Supports port presets (`common`, `web`, `database`, `admin`), comma-separated lists, and ranges (`22,80,443,8000-8010`).
- Identifies well-known services, measures per-port latency in milliseconds, distinguishes `open` / `closed` / `filtered` states, and supports optional lightweight service banner grabbing.

### 4. Interactive CIDR Quick Reference
- Searchable `/0`–`/32` subnet mask, wildcard mask, capacity, and real-world use-case table. Clicking any row loads it directly into the Subnet Calculator.

---

## Project Structure

```text
Network-Engineering-Toolkit/
├── app.py                        # Flask server and REST API endpoints
├── cli.py                        # CLI entrypoint (subnet, vlsm, contains, scan, interactive)
├── network_toolkit/
│   ├── __init__.py
│   ├── __main__.py               # Enables `python -m network_toolkit`
│   ├── subnet.py                 # 32-bit bitwise subnet math, splitter, VLSM & CIDR reference
│   ├── scanner.py                # Bounded multi-threaded TCP connect scanner
│   └── cli.py                    # Subcommand & interactive terminal UI
├── templates/
│   ├── index.html
│   ├── header.html
│   └── toolkit/
│       ├── subnet.html
│       ├── vlsm.html
│       ├── scanner.html
│       └── reference.html
├── public/static/
│   ├── logo.png                  # ALG brand logo & favicon
│   ├── style.css                 # Swiss Blueprint (light) & Hardware Rack (dark) theme
│   ├── app.js                    # Shared top-rail navigation, theme, CSV export
│   ├── subnet.js
│   ├── vlsm.js
│   ├── scanner.js
│   └── reference.js
├── tests/
│   ├── test_subnet.py
│   ├── test_scanner.py
│   └── test_api_and_cli.py
├── pyproject.toml
├── requirements.txt
└── requirements-dev.txt
```

---

## Quick Start

### 1. Install dependencies
```bash
pip install -r requirements-dev.txt
```

### 2. Run the Web App
```bash
python app.py
```
Then open `http://127.0.0.1:5000` in your browser.

### 3. Use the CLI
```bash
# Subnet calculation with 32-bit binary breakdown
python cli.py subnet 192.168.1.10/24 --binary

# Subnet calculation using a dotted mask + equal split into /26 subnets
python cli.py subnet 172.16.45.200 --mask 255.255.255.0 --split 26

# VLSM allocation plan
python cli.py vlsm 192.168.10.0/24 Engineering:60 Sales:28 Guest:14 Link:2

# Check whether an IP belongs to a CIDR block
python cli.py contains 10.0.0.0/24 10.0.0.42

# Scan local TCP ports (authorized targets only)
python cli.py scan 127.0.0.1 --ports web --timeout 0.4

# Launch interactive terminal menu
python cli.py
```
All CLI subcommands also support `--json` for scripting and automation.

---

## REST API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Health check |
| `GET` | `/api/reference` | Complete `/0`–`/32` CIDR cheat sheet |
| `POST` | `/api/subnet` | Calculate IPv4 subnet metrics & binary breakdown |
| `POST` | `/api/subnet/contains` | Check if an IPv4 address belongs to a CIDR block |
| `POST` | `/api/subnet/split` | Split a CIDR block into equal-size child subnets |
| `POST` | `/api/subnet/vlsm` | Compute optimal VLSM allocations & free CIDR blocks |
| `POST` | `/api/scan` | Execute a bounded multi-threaded TCP port scan |

---

## Running Tests

```bash
python -m pytest -v
```

The test suite cross-checks our bitwise subnet math against Python's standard `ipaddress` library across every prefix `/0`–`/32`, verifies VLSM non-overlap and free-space summarization, tests the TCP port scanner deterministically against ephemeral local sockets, and exercises all Flask API endpoints and CLI commands.

---

## Authorized Use Notice

The TCP Port Scanner is designed for network diagnostics, learning, and security verification on `127.0.0.1` (localhost) or hosts and networks you own or have explicit authorization to test. Web-based scans are capped at 1,024 ports per request to ensure responsible resource usage.

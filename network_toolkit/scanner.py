"""Multi-threaded TCP Connect Port Scanner with service identification.

Intended exclusively for network diagnostics and security verification on
localhost or hosts/networks you own or have explicit authorization to test.
"""

from __future__ import annotations

import errno
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

_TIMEOUT_ERRNOS = {
    code
    for code in (
        getattr(errno, "ETIMEDOUT", None),
        getattr(errno, "EAGAIN", None),
        getattr(errno, "EWOULDBLOCK", None),
        getattr(errno, "WSAETIMEDOUT", None),
        getattr(errno, "WSAEWOULDBLOCK", None),
        10060,  # Windows WSAETIMEDOUT
        10035,  # Windows WSAEWOULDBLOCK
    )
    if code is not None
}

MAX_WEB_PORTS = 1024
MAX_WORKERS = 100
MIN_TIMEOUT = 0.05
MAX_TIMEOUT = 3.0

WELL_KNOWN_SERVICES: dict[int, tuple[str, str]] = {
    20: ("FTP-Data", "File Transfer Protocol (Data)"),
    21: ("FTP", "File Transfer Protocol (Control)"),
    22: ("SSH", "Secure Shell"),
    23: ("Telnet", "Unencrypted Remote Terminal"),
    25: ("SMTP", "Simple Mail Transfer Protocol"),
    53: ("DNS", "Domain Name System"),
    67: ("DHCP", "Dynamic Host Configuration Protocol"),
    69: ("TFTP", "Trivial File Transfer Protocol"),
    80: ("HTTP", "Hypertext Transfer Protocol"),
    110: ("POP3", "Post Office Protocol v3"),
    111: ("RPCBind", "ONC RPC Portmapper"),
    123: ("NTP", "Network Time Protocol"),
    135: ("MSRPC", "Microsoft RPC Endpoint Mapper"),
    139: ("NetBIOS", "NetBIOS Session Service"),
    143: ("IMAP", "Internet Message Access Protocol"),
    161: ("SNMP", "Simple Network Management Protocol"),
    389: ("LDAP", "Lightweight Directory Access Protocol"),
    443: ("HTTPS", "HTTP over TLS/SSL"),
    445: ("SMB", "Server Message Block"),
    465: ("SMTPS", "SMTP over TLS"),
    500: ("ISAKMP", "IPsec IKE Key Exchange"),
    514: ("Syslog", "System Logging Protocol"),
    587: ("SMTP-Sub", "Mail Message Submission"),
    636: ("LDAPS", "LDAP over TLS"),
    993: ("IMAPS", "IMAP over TLS"),
    995: ("POP3S", "POP3 over TLS"),
    1433: ("MSSQL", "Microsoft SQL Server"),
    1521: ("Oracle", "Oracle Database Listener"),
    1723: ("PPTP", "Point-to-Point Tunneling Protocol"),
    2049: ("NFS", "Network File System"),
    2375: ("Docker", "Docker Engine API (Unencrypted)"),
    3000: ("Dev-HTTP", "Web Development Server (Node/Grafana)"),
    3306: ("MySQL", "MySQL / MariaDB Database"),
    3389: ("RDP", "Remote Desktop Protocol"),
    5000: ("Flask/Dev", "Python / Local Web Application"),
    5432: ("PostgreSQL", "PostgreSQL Database"),
    5672: ("AMQP", "RabbitMQ Message Broker"),
    5900: ("VNC", "Virtual Network Computing"),
    6379: ("Redis", "Redis In-Memory Data Store"),
    8000: ("HTTP-Alt", "Alternate HTTP / Python Server"),
    8080: ("HTTP-Proxy", "HTTP Proxy / Alternate Web Server"),
    8443: ("HTTPS-Alt", "Alternate HTTPS Server"),
    9000: ("App-Admin", "SonarQube / PHP-FPM / Admin UI"),
    9090: ("Prometheus", "Prometheus / Monitoring Endpoint"),
    9200: ("Elasticsearch", "Elasticsearch HTTP REST API"),
    27017: ("MongoDB", "MongoDB Database"),
}

PORT_PRESETS: dict[str, list[int]] = {
    "common": [
        21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 587, 993,
        1433, 3000, 3306, 3389, 5000, 5432, 5900, 6379, 8000, 8080, 8443, 27017,
    ],
    "web": [80, 443, 3000, 4000, 5000, 5173, 8000, 8080, 8081, 8443, 8888, 9000],
    "database": [1433, 1521, 3306, 5432, 6379, 9200, 27017],
    "admin": [21, 22, 23, 53, 161, 389, 445, 636, 3389, 5900, 9090],
}


def identify_service(port: int) -> tuple[str, str]:
    """Identify the common service name and description for a TCP port."""
    if port in WELL_KNOWN_SERVICES:
        return WELL_KNOWN_SERVICES[port]
    try:
        name = socket.getservbyport(port, "tcp").upper()
        return name, f"Registered TCP service ({name})"
    except OSError:
        return "Unknown", "Unregistered or custom service"


def parse_port_spec(port_spec: str, max_ports: int | None = MAX_WEB_PORTS) -> list[int]:
    """Parse a port preset, comma-separated list, or range specification.

    Examples:
      - 'common', 'web', 'database', 'admin'
      - '22,80,443'
      - '8000-8010'
      - '22, 80, 443, 8000-8005'
    """
    if not port_spec or not isinstance(port_spec, str) or not port_spec.strip():
        raise ValueError("Port specification cannot be empty (e.g., 'common' or '22,80,443').")

    cleaned = port_spec.strip().lower()
    if cleaned in PORT_PRESETS:
        return list(PORT_PRESETS[cleaned])

    ports: set[int] = set()
    tokens = [token.strip() for token in cleaned.split(",") if token.strip()]
    if not tokens:
        raise ValueError("No valid ports specified.")

    for token in tokens:
        if "-" in token:
            bounds = token.split("-")
            if len(bounds) != 2 or not bounds[0].strip().isdigit() or not bounds[1].strip().isdigit():
                raise ValueError(f"Invalid port range '{token}'. Use format like '8000-8080'.")
            start_port = int(bounds[0].strip())
            end_port = int(bounds[1].strip())
            if not (1 <= start_port <= 65535 and 1 <= end_port <= 65535):
                raise ValueError(f"Port range '{token}' must stay within 1-65535.")
            if start_port > end_port:
                raise ValueError(f"Invalid port range '{token}': start port exceeds end port.")
            range_len = end_port - start_port + 1
            if max_ports is not None and (len(ports) + range_len) > max_ports:
                raise ValueError(
                    f"Port scan limited to at most {max_ports} ports per request (requested exceeds limit)."
                )
            ports.update(range(start_port, end_port + 1))
        else:
            if not token.isdigit():
                raise ValueError(
                    f"Invalid port '{token}'. Use integers (1-65535), ranges (80-90), "
                    f"or a preset ({', '.join(PORT_PRESETS)})."
                )
            port_num = int(token)
            if not 1 <= port_num <= 65535:
                raise ValueError(f"Port {port_num} is out of range (1-65535).")
            ports.add(port_num)

    if max_ports is not None and len(ports) > max_ports:
        raise ValueError(
            f"Port scan limited to at most {max_ports} ports per request (got {len(ports)})."
        )
    return sorted(ports)


def resolve_target(target: str) -> str:
    """Resolve an IPv4 address or hostname to a concrete IPv4 address."""
    cleaned = target.strip()
    if not cleaned:
        raise ValueError("Target host or IPv4 address cannot be empty.")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError(f"Invalid target '{target}': spaces are not allowed.")
    try:
        infos = socket.getaddrinfo(cleaned, None, socket.AF_INET, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve target host '{cleaned}': {exc}") from exc
    if not infos:
        raise ValueError(f"No IPv4 address found for target '{cleaned}'.")
    return str(infos[0][4][0])


def _sanitize_banner(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace")
    cleaned = "".join(ch if 32 <= ord(ch) <= 126 else " " for ch in text)
    return " ".join(cleaned.split())[:120]


def _probe_single_port(
    ip: str,
    port: int,
    timeout: float,
    grab_banner: bool,
) -> dict[str, Any]:
    start = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        err = sock.connect_ex((ip, port))
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        service, description = identify_service(port)
        if err == 0:
            banner = ""
            if grab_banner:
                banner = _try_grab_banner(sock, port, min(timeout, 0.35))
            return {
                "port": port,
                "state": "open",
                "service": service,
                "description": description,
                "latency_ms": latency_ms,
                "banner": banner,
            }
        state = "filtered" if err in _TIMEOUT_ERRNOS else "closed"
        return {
            "port": port,
            "state": state,
            "service": service,
            "description": description,
            "latency_ms": latency_ms,
            "banner": "",
        }
    except OSError:
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        service, description = identify_service(port)
        return {
            "port": port,
            "state": "filtered",
            "service": service,
            "description": description,
            "latency_ms": latency_ms,
            "banner": "",
        }
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _try_grab_banner(sock: socket.socket, port: int, banner_timeout: float) -> str:
    """Attempt a brief, non-destructive banner read on an already-connected socket."""
    try:
        sock.settimeout(banner_timeout)
        if port in (80, 3000, 5000, 8000, 8080, 8081, 8888, 9000):
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
        data = sock.recv(256)
        if data:
            return _sanitize_banner(data)
    except OSError:
        return ""
    return ""


def scan_ports(
    target: str,
    ports: list[int] | str = "common",
    timeout: float = 0.5,
    workers: int = 50,
    grab_banner: bool = False,
    max_ports: int | None = MAX_WEB_PORTS,
    include_closed: bool = False,
) -> dict[str, Any]:
    """Execute a bounded multi-threaded TCP connect scan against `target`."""
    resolved_ip = resolve_target(target)

    if isinstance(ports, str):
        port_list = parse_port_spec(ports, max_ports=max_ports)
    else:
        port_list = sorted({int(p) for p in ports})
        if not port_list:
            raise ValueError("Port list cannot be empty.")
        if any(not 1 <= p <= 65535 for p in port_list):
            raise ValueError("All port numbers must be between 1 and 65535.")
        if max_ports is not None and len(port_list) > max_ports:
            raise ValueError(f"Port scan limited to at most {max_ports} ports per request.")

    try:
        timeout_val = float(timeout)
    except (TypeError, ValueError) as exc:
        raise ValueError("Timeout must be a numeric value in seconds.") from exc
    if not MIN_TIMEOUT <= timeout_val <= MAX_TIMEOUT:
        raise ValueError(f"Timeout must be between {MIN_TIMEOUT}s and {MAX_TIMEOUT}s.")

    try:
        worker_count = int(workers)
    except (TypeError, ValueError) as exc:
        raise ValueError("Workers must be a positive integer.") from exc
    worker_count = max(1, min(worker_count, MAX_WORKERS, len(port_list)))

    started = time.perf_counter()
    results: list[dict[str, Any]] = []

    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = [
            executor.submit(_probe_single_port, resolved_ip, port, timeout_val, grab_banner)
            for port in port_list
        ]
        for future in as_completed(futures):
            results.append(future.result())

    duration_s = round(time.perf_counter() - started, 3)
    results.sort(key=lambda item: item["port"])

    open_ports = [item for item in results if item["state"] == "open"]
    closed_count = sum(1 for item in results if item["state"] == "closed")
    filtered_count = sum(1 for item in results if item["state"] == "filtered")

    response: dict[str, Any] = {
        "target": target.strip(),
        "resolved_ip": resolved_ip,
        "total_scanned": len(port_list),
        "open_count": len(open_ports),
        "closed_count": closed_count,
        "filtered_count": filtered_count,
        "duration_seconds": duration_s,
        "timeout_seconds": timeout_val,
        "banner_grabbing": grab_banner,
        "open_ports": open_ports,
    }
    if include_closed or len(port_list) <= 64:
        response["results"] = results
    return response

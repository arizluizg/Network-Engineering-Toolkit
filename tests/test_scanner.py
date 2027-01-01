"""Deterministic unit tests for the TCP port scanner using local ephemeral sockets."""

from __future__ import annotations

import socket
import threading
from contextlib import contextmanager
from typing import Iterator

import pytest

from network_toolkit.scanner import identify_service, parse_port_spec, scan_ports


@contextmanager
def _local_tcp_server(banner: bytes = b"") -> Iterator[int]:
    """Spin up a lightweight local TCP server on an ephemeral localhost port."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]
    stop_event = threading.Event()

    def _serve() -> None:
        srv.settimeout(0.1)
        while not stop_event.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                if banner:
                    conn.sendall(banner)
            except OSError:
                pass
            finally:
                conn.close()

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        stop_event.set()
        srv.close()
        thread.join(timeout=1.0)


def _unused_local_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def test_parse_port_spec_presets_and_ranges() -> None:
    assert 22 in parse_port_spec("common")
    assert 443 in parse_port_spec("web")
    assert parse_port_spec("443, 80, 22, 80") == [22, 80, 443]
    assert parse_port_spec("8000-8003, 22") == [22, 8000, 8001, 8002, 8003]

    with pytest.raises(ValueError):
        parse_port_spec("1-2000", max_ports=1024)
    with pytest.raises(ValueError):
        parse_port_spec("100-50")
    with pytest.raises(ValueError):
        parse_port_spec("70000")
    with pytest.raises(ValueError):
        parse_port_spec("notaport")


def test_identify_service() -> None:
    svc, _ = identify_service(22)
    assert svc == "SSH"
    svc_http, _ = identify_service(443)
    assert svc_http == "HTTPS"


def test_scan_ports_detects_open_closed_and_banner() -> None:
    closed_port = _unused_local_port()
    with _local_tcp_server(banner=b"SSH-2.0-NetKitMock\r\n") as open_port:
        result = scan_ports(
            target="127.0.0.1",
            ports=[open_port, closed_port],
            timeout=0.3,
            workers=4,
            grab_banner=True,
            include_closed=True,
        )

    assert result["resolved_ip"] == "127.0.0.1"
    assert result["total_scanned"] == 2
    assert result["open_count"] == 1
    assert result["open_ports"][0]["port"] == open_port
    assert result["open_ports"][0]["state"] == "open"
    assert "SSH-2.0-NetKitMock" in result["open_ports"][0]["banner"]

    by_port = {row["port"]: row for row in result["results"]}
    assert by_port[closed_port]["state"] in {"closed", "filtered"}


def test_scan_ports_validation() -> None:
    with pytest.raises(ValueError):
        scan_ports("", ports="common")
    with pytest.raises(ValueError):
        scan_ports("127.0.0.1", ports="80", timeout=10.0)
    with pytest.raises(ValueError):
        scan_ports("127.0.0.1", ports=[], timeout=0.2)

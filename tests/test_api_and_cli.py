"""Integration tests for Flask API endpoints and the CLI entrypoint."""

from __future__ import annotations

import json
import socket
import threading

import pytest

from app import app
from network_toolkit.cli import main as cli_main


@pytest.fixture()
def client():
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


def test_home_and_health_routes(client) -> None:
    home = client.get("/")
    assert home.status_code == 200
    assert b"Network Engineering Toolkit" in home.data

    for asset in (
        "/static/logo.png",
        "/static/style.css",
        "/static/app.js",
        "/static/subnet.js",
        "/static/vlsm.js",
        "/static/scanner.js",
        "/static/reference.js",
    ):
        asset_resp = client.get(asset)
        assert asset_resp.status_code == 200, f"Missing static asset: {asset}"

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.get_json()["status"] == "ok"

    ref = client.get("/api/reference")
    assert ref.status_code == 200
    assert len(ref.get_json()["rows"]) == 33


def test_subnet_api_routes(client) -> None:
    resp = client.post("/api/subnet", json={"target": "10.20.30.40/26"})
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["cidr"] == "10.20.30.0/26"
    assert data["broadcast_address"] == "10.20.30.63"
    assert data["usable_hosts"] == 62

    bad = client.post("/api/subnet", json={"target": "999.1.1.1/24"})
    assert bad.status_code == 400
    assert "error" in bad.get_json()

    contains = client.post(
        "/api/subnet/contains", json={"cidr": "10.20.30.0/26", "ip": "10.20.30.55"}
    )
    assert contains.status_code == 200
    assert contains.get_json()["belongs"] is True

    split_resp = client.post("/api/subnet/split", json={"cidr": "192.168.1.0/24", "new_prefix": 26})
    assert split_resp.status_code == 200
    assert split_resp.get_json()["total_subnets"] == 4

    vlsm_resp = client.post(
        "/api/subnet/vlsm",
        json={
            "cidr": "192.168.10.0/24",
            "requirements": [{"name": "LAN", "hosts": 50}, {"name": "WAN", "hosts": 2}],
        },
    )
    assert vlsm_resp.status_code == 200
    assert len(vlsm_resp.get_json()["allocations"]) == 2


def test_scan_api_and_cli_against_local_socket(client, capsys) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    open_port = srv.getsockname()[1]

    def _accept_loop() -> None:
        srv.settimeout(0.2)
        for _ in range(10):
            try:
                conn, _ = srv.accept()
                conn.close()
            except OSError:
                break

    thread = threading.Thread(target=_accept_loop, daemon=True)
    thread.start()

    try:
        resp = client.post(
            "/api/scan",
            json={"target": "127.0.0.1", "ports": str(open_port), "timeout": 0.3},
        )
        assert resp.status_code == 200
        body = resp.get_json()
        assert body["open_count"] == 1
        assert body["open_ports"][0]["port"] == open_port

        exit_code = cli_main(["scan", "127.0.0.1", "--ports", str(open_port), "--json"])
        assert exit_code == 0
        cli_out = json.loads(capsys.readouterr().out)
        assert cli_out["open_count"] == 1
    finally:
        srv.close()
        thread.join(timeout=1.0)


def test_cli_subnet_vlsm_and_contains(capsys) -> None:
    assert cli_main(["subnet", "192.168.1.10/24", "--json"]) == 0
    sub_out = json.loads(capsys.readouterr().out)
    assert sub_out["network_address"] == "192.168.1.0"

    assert cli_main(["vlsm", "192.168.10.0/24", "Eng:60", "Sales:20", "--json"]) == 0
    vlsm_out = json.loads(capsys.readouterr().out)
    assert len(vlsm_out["allocations"]) == 2

    assert cli_main(["contains", "192.168.1.0/24", "192.168.1.99", "--json"]) == 0
    con_out = json.loads(capsys.readouterr().out)
    assert con_out["belongs"] is True

    assert cli_main(["subnet", "invalid-ip"]) == 2

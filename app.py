"""Flask Web Application for Network Engineering Toolkit."""

from __future__ import annotations

import os
from typing import Any

from flask import Flask, Response, jsonify, render_template, request

from network_toolkit.scanner import MAX_WEB_PORTS, PORT_PRESETS, scan_ports
from network_toolkit.subnet import (
    build_cidr_reference,
    calculate_subnet,
    calculate_vlsm,
    check_ip_in_subnet,
    split_subnet,
)

app = Flask(
    __name__,
    template_folder="templates",
    static_folder="public/static",
    static_url_path="/static",
)


@app.after_request
def _add_security_headers(response: Response) -> Response:
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    return response


def _json_body() -> dict[str, Any]:
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ValueError("Request body must be a valid JSON object.")
    return data


@app.get("/")
def index() -> str:
    return render_template("index.html", port_presets=PORT_PRESETS, max_web_ports=MAX_WEB_PORTS)


@app.get("/api/health")
def api_health() -> Response:
    return jsonify({"status": "ok", "service": "network-engineering-toolkit"})


@app.get("/api/reference")
def api_reference() -> Response:
    return jsonify({"rows": build_cidr_reference()})


@app.post("/api/subnet")
def api_subnet() -> tuple[Response, int] | Response:
    try:
        body = _json_body()
        target = str(body.get("target", ""))
        mask = body.get("mask")
        details = calculate_subnet(target, mask).to_dict()
        return jsonify(details)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.post("/api/subnet/contains")
def api_subnet_contains() -> tuple[Response, int] | Response:
    try:
        body = _json_body()
        cidr = str(body.get("cidr", ""))
        ip = str(body.get("ip", ""))
        result = check_ip_in_subnet(cidr, ip)
        return jsonify(result)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.post("/api/subnet/split")
def api_subnet_split() -> tuple[Response, int] | Response:
    try:
        body = _json_body()
        cidr = str(body.get("cidr", ""))
        raw_prefix = body.get("new_prefix")
        raw_count = body.get("subnet_count")

        new_prefix = int(raw_prefix) if raw_prefix not in (None, "") else None
        subnet_count = int(raw_count) if raw_count not in (None, "") else None
        result = split_subnet(cidr, new_prefix=new_prefix, subnet_count=subnet_count)
        return jsonify(result)
    except (TypeError, ValueError) as exc:
        return jsonify({"error": str(exc)}), 400


@app.post("/api/subnet/vlsm")
def api_subnet_vlsm() -> tuple[Response, int] | Response:
    try:
        body = _json_body()
        cidr = str(body.get("cidr", ""))
        requirements = body.get("requirements")
        if not isinstance(requirements, list):
            raise ValueError("'requirements' must be a list of {name, hosts} objects.")
        allow_rfc3021 = bool(body.get("allow_rfc3021", False))
        result = calculate_vlsm(cidr, requirements, allow_rfc3021=allow_rfc3021)
        return jsonify(result)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.post("/api/scan")
def api_scan() -> tuple[Response, int] | Response:
    try:
        body = _json_body()
        target = str(body.get("target", ""))
        ports = body.get("ports", "common")
        timeout = body.get("timeout", 0.5)
        workers = body.get("workers", 50)
        grab_banner = bool(body.get("grab_banner", False))
        include_closed = bool(body.get("include_closed", False))

        result = scan_ports(
            target=target,
            ports=ports,
            timeout=timeout,
            workers=workers,
            grab_banner=grab_banner,
            max_ports=MAX_WEB_PORTS,
            include_closed=include_closed,
        )
        return jsonify(result)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(host=host, port=port, debug=debug)

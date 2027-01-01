"""Network Engineering Toolkit — IPv4 Subnet Calculator, VLSM Planner & TCP Port Scanner."""

from network_toolkit.scanner import (
    MAX_WEB_PORTS,
    PORT_PRESETS,
    WELL_KNOWN_SERVICES,
    parse_port_spec,
    scan_ports,
)
from network_toolkit.subnet import (
    build_cidr_reference,
    calculate_subnet,
    calculate_vlsm,
    check_ip_in_subnet,
    split_subnet,
)

__all__ = [
    "MAX_WEB_PORTS",
    "PORT_PRESETS",
    "WELL_KNOWN_SERVICES",
    "build_cidr_reference",
    "calculate_subnet",
    "calculate_vlsm",
    "check_ip_in_subnet",
    "parse_port_spec",
    "scan_ports",
    "split_subnet",
]

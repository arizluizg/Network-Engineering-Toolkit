"""Command-line interface for Network Engineering Toolkit."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from network_toolkit.scanner import PORT_PRESETS, scan_ports
from network_toolkit.subnet import (
    calculate_subnet,
    calculate_vlsm,
    check_ip_in_subnet,
    split_subnet,
)


def _print_header(title: str) -> None:
    bar = "=" * max(len(title) + 4, 52)
    print(f"\n{bar}\n  {title}\n{bar}")


def _print_subnet(data: dict[str, Any], show_binary: bool = False) -> None:
    _print_header(f"IPv4 Subnet Analysis — {data['cidr']}")
    rows = [
        ("Input IP", data["input_ip"]),
        ("Normalized CIDR", data["cidr"]),
        ("Network Address", data["network_address"]),
        ("Broadcast Address", data["broadcast_address"]),
        ("Usable Host Range", data["usable_range"]),
        ("Total Addresses", f"{data['total_addresses']:,}"),
        ("Usable Hosts", f"{data['usable_hosts']:,}"),
        ("Subnet Mask", f"{data['subnet_mask']} (/{data['prefix']})"),
        ("Wildcard Mask", data["wildcard_mask"]),
        ("Host Bits", str(data["host_bits"])),
        ("IP Class / Scope", f"{data['ip_class']} — {data['scope']}"),
        ("Hex (IP / Net)", f"{data['ip_hex']} / {data['network_hex']}"),
    ]
    for label, value in rows:
        print(f"  {label:<20} : {value}")

    if data.get("special_note"):
        print(f"\n  [Note] {data['special_note']}")

    print("\n  Bitwise Math Breakdown:")
    for step in data["math_steps"]:
        print(f"    {step['step']:<34} {step['formula']}  =>  {step['result']}")

    if show_binary:
        b = data["binary"]
        print("\n  Binary Breakdown (32-bit):")
        print(f"    IP Address  : {b['ip_dotted']}")
        print(f"    Subnet Mask : {b['mask_dotted']}")
        print(f"    Wildcard    : {b['wildcard_dotted']}")
        print(f"    Network     : {b['network_dotted']}")
        print(f"    Broadcast   : {b['broadcast_dotted']}")


def _print_split(data: dict[str, Any]) -> None:
    _print_header(
        f"Equal Subnet Split — {data['parent_cidr']} -> /{data['new_prefix']} "
        f"({data['total_subnets']:,} subnets)"
    )
    print(
        f"  Mask: {data['subnet_mask']} | Wildcard: {data['wildcard_mask']} | "
        f"Usable hosts/subnet: {data['usable_hosts_per_subnet']:,}\n"
    )
    print(f"  {'#':<5} {'CIDR':<20} {'Usable Host Range':<35} {'Broadcast':<16}")
    print("  " + "-" * 78)
    for item in data["subnets"]:
        print(
            f"  {item['index']:<5} {item['cidr']:<20} "
            f"{item['usable_range']:<35} {item['broadcast_address']:<16}"
        )
    if data["truncated"]:
        print(
            f"\n  ... showing first {data['returned_subnets']} of "
            f"{data['total_subnets']:,} subnets."
        )


def _print_vlsm(data: dict[str, Any]) -> None:
    _print_header(f"VLSM Allocation Plan — Base {data['base_cidr']}")
    print(
        f"  Allocated: {data['allocated_addresses']:,} / {data['base_total_addresses']:,} "
        f"addresses ({data['space_used_pct']}%) | Free: {data['remaining_addresses']:,}\n"
    )
    print(
        f"  {'Subnet':<18} {'Need':>6} {'Usable':>7} {'CIDR':<19} "
        f"{'Usable Range':<33} {'Broadcast':<15}"
    )
    print("  " + "-" * 102)
    for item in data["allocations"]:
        print(
            f"  {item['name'][:18]:<18} {item['required_hosts']:>6} {item['usable_hosts']:>7} "
            f"{item['allocated_cidr']:<19} {item['usable_range']:<33} "
            f"{item['broadcast_address']:<15}"
        )
    if data["free_blocks"]:
        free_list = ", ".join(block["cidr"] for block in data["free_blocks"])
        print(f"\n  Unallocated CIDR Blocks: {free_list}")


def _print_scan(data: dict[str, Any], show_all: bool = False) -> None:
    _print_header(f"TCP Port Scan — {data['target']} ({data['resolved_ip']})")
    print(
        f"  Scanned: {data['total_scanned']} ports in {data['duration_seconds']}s | "
        f"Open: {data['open_count']} | Closed: {data['closed_count']} | "
        f"Filtered: {data['filtered_count']}\n"
    )
    rows = data.get("results", data["open_ports"]) if show_all else data["open_ports"]
    if not rows:
        print("  No open TCP ports detected in the scanned range.")
        return

    print(f"  {'Port':<8} {'State':<10} {'Service':<14} {'Latency':<10} {'Banner / Details'}")
    print("  " + "-" * 78)
    for item in rows:
        detail = item["banner"] if item["banner"] else item["description"]
        print(
            f"  {item['port']:<8} {item['state']:<10} {item['service']:<14} "
            f"{item['latency_ms']:>6.2f} ms  {detail}"
        )


def _parse_vlsm_args(entries: list[str]) -> list[dict[str, Any]]:
    requirements: list[dict[str, Any]] = []
    for raw in entries:
        if ":" in raw:
            name, count_str = raw.rsplit(":", 1)
        elif "=" in raw:
            name, count_str = raw.rsplit("=", 1)
        else:
            raise ValueError(
                f"Invalid VLSM entry '{raw}'. Use 'Name:Hosts' format (e.g., 'Engineering:60')."
            )
        requirements.append({"name": name.strip(), "hosts": int(count_str.strip())})
    return requirements


def _run_interactive() -> int:
    print("\nNetwork Engineering Toolkit — Interactive CLI")
    print("Tip: Only scan localhost or hosts/networks you have authorization to test.")
    while True:
        print(
            "\nSelect a tool:\n"
            "  1) IPv4 Subnet / CIDR Calculator\n"
            "  2) Equal Subnet Splitter\n"
            "  3) VLSM Subnet Planner\n"
            "  4) Check IP in Subnet\n"
            "  5) TCP Port Scanner\n"
            "  0) Exit"
        )
        choice = input("\nChoice [0-5]: ").strip()
        try:
            if choice == "0" or choice.lower() in {"q", "quit", "exit"}:
                print("Goodbye!")
                return 0
            if choice == "1":
                target = input("Enter IP/CIDR (e.g. 192.168.1.10/24) or IP: ").strip()
                mask = None
                if "/" not in target and " " not in target:
                    mask = input("Enter prefix (e.g. 24) or mask (e.g. 255.255.255.0): ").strip()
                result = calculate_subnet(target, mask).to_dict()
                _print_subnet(result, show_binary=True)
            elif choice == "2":
                base = input("Base CIDR (e.g. 192.168.1.0/24): ").strip()
                new_prefix = int(input("Target prefix (e.g. 26): ").strip().lstrip("/"))
                _print_split(split_subnet(base, new_prefix=new_prefix))
            elif choice == "3":
                base = input("Base CIDR (e.g. 192.168.10.0/24): ").strip()
                raw = input("Requirements as Name:Hosts separated by spaces (e.g. HQ:60 Sales:25 Link:2): ")
                reqs = _parse_vlsm_args(raw.split())
                _print_vlsm(calculate_vlsm(base, reqs))
            elif choice == "4":
                cidr = input("CIDR block (e.g. 10.0.0.0/24): ").strip()
                ip = input("Candidate IPv4 (e.g. 10.0.0.42): ").strip()
                res = check_ip_in_subnet(cidr, ip)
                status = "YES — inside subnet" if res["belongs"] else "NO — outside subnet"
                print(f"\n  {res['candidate_ip']} in {res['cidr']}: {status} ({res['role']})")
            elif choice == "5":
                target = input("Target host/IP (e.g. 127.0.0.1): ").strip()
                ports = input(
                    f"Ports or preset ({'/'.join(PORT_PRESETS)}, e.g. 22,80,443,8000-8010) [common]: "
                ).strip() or "common"
                res = scan_ports(target, ports=ports, max_ports=4096)
                _print_scan(res)
            else:
                print("  Invalid choice. Pick 0-5.")
        except (ValueError, KeyboardInterrupt) as exc:
            if isinstance(exc, KeyboardInterrupt):
                print("\nCancelled.")
                return 0
            print(f"\n  [Error] {exc}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netkit",
        description="Network Engineering Toolkit — IPv4 Subnet Calculator, VLSM Planner & TCP Port Scanner",
    )
    sub = parser.add_subparsers(dest="command")

    # subnet
    p_sub = sub.add_parser("subnet", help="Calculate IPv4 network range, mask, wildcard, broadcast, and hosts")
    p_sub.add_argument("target", help="IPv4 CIDR (e.g. 192.168.1.10/24) or IP address")
    p_sub.add_argument("--mask", "-m", help="Optional subnet mask or prefix (e.g. 255.255.255.0 or 24)")
    p_sub.add_argument("--split", "-s", type=int, help="Optionally split into equal subnets of this prefix")
    p_sub.add_argument("--binary", "-b", action="store_true", help="Include 32-bit binary octet table")
    p_sub.add_argument("--json", action="store_true", help="Output raw JSON")

    # vlsm
    p_vlsm = sub.add_parser("vlsm", help="Allocate Variable Length Subnet Masks (VLSM) largest-first")
    p_vlsm.add_argument("base_cidr", help="Base CIDR block (e.g. 192.168.10.0/24)")
    p_vlsm.add_argument("requirements", nargs="+", help="Entries in Name:Hosts format (e.g. Eng:60 Sales:25)")
    p_vlsm.add_argument("--rfc3021", action="store_true", help="Allow /31 for 2-host links and /32 for 1-host")
    p_vlsm.add_argument("--json", action="store_true", help="Output raw JSON")

    # contains
    p_con = sub.add_parser("contains", help="Check whether an IPv4 address belongs to a CIDR subnet")
    p_con.add_argument("cidr", help="CIDR block (e.g. 10.0.0.0/24)")
    p_con.add_argument("ip", help="IPv4 address to test")
    p_con.add_argument("--json", action="store_true", help="Output raw JSON")

    # scan
    p_scan = sub.add_parser("scan", help="Multi-threaded TCP connect port scanner (authorized targets only)")
    p_scan.add_argument("target", help="Target hostname or IPv4 address (e.g. 127.0.0.1)")
    p_scan.add_argument(
        "--ports",
        "-p",
        default="common",
        help=f"Port spec (e.g. 22,80,443,8000-8010) or preset ({', '.join(PORT_PRESETS)})",
    )
    p_scan.add_argument("--timeout", "-t", type=float, default=0.5, help="Per-port timeout in seconds (0.05-3.0)")
    p_scan.add_argument("--workers", "-w", type=int, default=50, help="Concurrent socket workers (1-100)")
    p_scan.add_argument("--banner", action="store_true", help="Attempt lightweight service banner grabbing")
    p_scan.add_argument("--all", dest="show_all", action="store_true", help="Show closed/filtered ports too")
    p_scan.add_argument("--json", action="store_true", help="Output raw JSON")

    # interactive
    sub.add_parser("interactive", help="Launch interactive terminal menu")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None or args.command == "interactive":
        return _run_interactive()

    try:
        if args.command == "subnet":
            details = calculate_subnet(args.target, args.mask).to_dict()
            split_data = split_subnet(details["cidr"], new_prefix=args.split) if args.split is not None else None
            if args.json:
                payload: dict[str, Any] = details
                if split_data is not None:
                    payload = {"subnet": details, "split": split_data}
                print(json.dumps(payload, indent=2))
            else:
                _print_subnet(details, show_binary=args.binary)
                if split_data is not None:
                    _print_split(split_data)
            return 0

        if args.command == "vlsm":
            reqs = _parse_vlsm_args(args.requirements)
            plan = calculate_vlsm(args.base_cidr, reqs, allow_rfc3021=args.rfc3021)
            if args.json:
                print(json.dumps(plan, indent=2))
            else:
                _print_vlsm(plan)
            return 0

        if args.command == "contains":
            res = check_ip_in_subnet(args.cidr, args.ip)
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                verdict = "INSIDE" if res["belongs"] else "OUTSIDE"
                print(f"{res['candidate_ip']} is {verdict} {res['cidr']} ({res['role']})")
            return 0

        if args.command == "scan":
            res = scan_ports(
                target=args.target,
                ports=args.ports,
                timeout=args.timeout,
                workers=args.workers,
                grab_banner=args.banner,
                max_ports=4096,
                include_closed=args.show_all,
            )
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                _print_scan(res, show_all=args.show_all)
            return 0

    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

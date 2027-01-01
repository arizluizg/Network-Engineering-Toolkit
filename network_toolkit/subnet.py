"""IPv4 CIDR & Subnet Calculator, Equal Subnet Splitter, and VLSM Planner.

Implemented using explicit 32-bit unsigned integer bitwise arithmetic so every
network range, wildcard mask, broadcast address, and binary split is transparent
and verifiable.
"""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass
from typing import Any

UINT32_MAX = 0xFFFFFFFF
MAX_SPLIT_SUBNETS = 256

# Special-purpose IPv4 blocks checked in order of specificity.
_SPECIAL_RANGES: tuple[tuple[str, int, str], ...] = (
    ("255.255.255.255", 32, "Limited Broadcast"),
    ("0.0.0.0", 8, "This Network / Unspecified (RFC 1122)"),
    ("10.0.0.0", 8, "Private (RFC 1918)"),
    ("100.64.0.0", 10, "Carrier-Grade NAT / Shared (RFC 6598)"),
    ("127.0.0.0", 8, "Loopback (RFC 1122)"),
    ("169.254.0.0", 16, "Link-Local / APIPA (RFC 3927)"),
    ("172.16.0.0", 12, "Private (RFC 1918)"),
    ("192.0.0.0", 24, "IETF Protocol Assignments (RFC 6890)"),
    ("192.0.2.0", 24, "Documentation / TEST-NET-1 (RFC 5737)"),
    ("192.168.0.0", 16, "Private (RFC 1918)"),
    ("198.18.0.0", 15, "Benchmarking (RFC 2544)"),
    ("198.51.100.0", 24, "Documentation / TEST-NET-2 (RFC 5737)"),
    ("203.0.113.0", 24, "Documentation / TEST-NET-3 (RFC 5737)"),
    ("224.0.0.0", 4, "Multicast (RFC 5771)"),
    ("240.0.0.0", 4, "Reserved / Experimental (RFC 1112)"),
)

_PREFIX_USE_CASES: dict[int, str] = {
    0: "Default route (all IPv4 addresses)",
    8: "Class A block / large ISP or enterprise",
    10: "Carrier-Grade NAT (RFC 6598)",
    12: "Large regional / RFC 1918 172.16.0.0/12",
    16: "Class B block / campus or VPC",
    20: "Medium cloud VPC / regional block",
    22: "Large office / multi-floor Wi-Fi",
    23: "Double Class C LAN (510 hosts)",
    24: "Standard LAN / VLAN (254 hosts)",
    25: "Half Class C subnet (126 hosts)",
    26: "Department VLAN (62 hosts)",
    27: "Small office / server VLAN (30 hosts)",
    28: "DMZ / small server cluster (14 hosts)",
    29: "Small ISP block / transit segment (6 hosts)",
    30: "Classic point-to-point router link (2 hosts)",
    31: "RFC 3021 point-to-point link (2 hosts, zero waste)",
    32: "Single host route / loopback interface",
}


@dataclass(frozen=True)
class SubnetDetails:
    """Complete IPv4 subnet calculation result."""

    input_ip: str
    cidr: str
    prefix: int
    host_bits: int
    subnet_mask: str
    wildcard_mask: str
    network_address: str
    broadcast_address: str
    first_usable: str
    last_usable: str
    usable_range: str
    total_addresses: int
    usable_hosts: int
    ip_class: str
    scope: str
    is_network_address: bool
    is_broadcast_address: bool
    ip_integer: int
    network_integer: int
    ip_hex: str
    network_hex: str
    special_note: str | None
    binary: dict[str, Any]
    math_steps: list[dict[str, str]]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def ipv4_to_int(ip_str: str) -> int:
    """Parse a dotted-decimal IPv4 string into an unsigned 32-bit integer."""
    cleaned = ip_str.strip()
    parts = cleaned.split(".")
    if len(parts) != 4:
        raise ValueError(f"Invalid IPv4 address '{ip_str}': expected 4 dot-separated octets.")

    value = 0
    for part in parts:
        if not part.isdigit():
            raise ValueError(f"Invalid octet '{part}' in IPv4 address '{ip_str}'.")
        if len(part) > 1 and part.startswith("0"):
            raise ValueError(
                f"Invalid leading zero in octet '{part}' of IPv4 address '{ip_str}'."
            )
        octet = int(part)
        if not 0 <= octet <= 255:
            raise ValueError(f"Octet {octet} out of range (0-255) in '{ip_str}'.")
        value = (value << 8) | octet
    return value


def int_to_ipv4(value: int) -> str:
    """Convert an unsigned 32-bit integer into dotted-decimal IPv4 format."""
    if not 0 <= value <= UINT32_MAX:
        raise ValueError(f"IPv4 integer {value} out of 32-bit range.")
    return ".".join(str((value >> shift) & 0xFF) for shift in (24, 16, 8, 0))


def int_to_binary_octets(value: int) -> str:
    """Format a 32-bit integer as four 8-bit binary octets separated by dots."""
    bits = f"{value:032b}"
    return ".".join(bits[i : i + 8] for i in range(0, 32, 8))


def int_to_hex(value: int) -> str:
    """Format a 32-bit integer as an uppercase 8-digit hex string."""
    return f"0x{value:08X}"


def prefix_to_mask_int(prefix: int) -> int:
    """Convert a CIDR prefix length (0-32) into a 32-bit subnet mask integer."""
    if not isinstance(prefix, int) or isinstance(prefix, bool) or not 0 <= prefix <= 32:
        raise ValueError(f"CIDR prefix must be an integer between 0 and 32, got {prefix!r}.")
    if prefix == 0:
        return 0
    return (UINT32_MAX << (32 - prefix)) & UINT32_MAX


def mask_str_to_prefix(mask_str: str) -> int:
    """Validate a contiguous dotted-decimal subnet mask and return its prefix length."""
    mask_int = ipv4_to_int(mask_str)
    inverted = (~mask_int) & UINT32_MAX
    if (inverted & (inverted + 1)) != 0:
        raise ValueError(
            f"Invalid subnet mask '{mask_str}': mask bits must be contiguous leading 1s."
        )
    return mask_int.bit_count()


def parse_ip_and_prefix(target: str, mask_or_prefix: str | int | None = None) -> tuple[int, int]:
    """Parse flexible IPv4 + CIDR/mask inputs into (ip_int, prefix).

    Supports:
      - '192.168.1.10/24'
      - '192.168.1.10/255.255.255.0'
      - '192.168.1.10 255.255.255.0'
      - target='192.168.1.10', mask_or_prefix='24' or '/24' or '255.255.255.0'
    """
    if not target or not isinstance(target, str) or not target.strip():
        raise ValueError("Please enter an IPv4 address or CIDR block (e.g., 192.168.1.10/24).")

    cleaned = target.strip()
    ip_part = cleaned
    suffix_part: str | int | None = mask_or_prefix

    if "/" in cleaned:
        pieces = cleaned.split("/")
        if len(pieces) != 2:
            raise ValueError(f"Invalid CIDR notation '{target}'.")
        ip_part, inline_suffix = pieces[0].strip(), pieces[1].strip()
        if suffix_part is None or (isinstance(suffix_part, str) and not suffix_part.strip()):
            suffix_part = inline_suffix
        elif str(suffix_part).lstrip("/").strip() != inline_suffix:
            # Allow explicit override when passed separately? Better to reject conflicting input.
            explicit_prefix = _parse_suffix(suffix_part)
            inline_prefix = _parse_suffix(inline_suffix)
            if explicit_prefix != inline_prefix:
                raise ValueError(
                    f"Conflicting prefix/mask: '/{inline_suffix}' in IP vs '{mask_or_prefix}'."
                )
    elif " " in cleaned and (suffix_part is None or str(suffix_part).strip() == ""):
        pieces = cleaned.split()
        if len(pieces) == 2:
            ip_part, suffix_part = pieces[0], pieces[1]
        else:
            raise ValueError(f"Invalid IP/mask format '{target}'.")

    if suffix_part is None or (isinstance(suffix_part, str) and not suffix_part.strip()):
        raise ValueError("Missing CIDR prefix or subnet mask (e.g., '/24' or '255.255.255.0').")

    ip_int = ipv4_to_int(ip_part)
    prefix = _parse_suffix(suffix_part)
    return ip_int, prefix


def _parse_suffix(suffix: str | int) -> int:
    if isinstance(suffix, int) and not isinstance(suffix, bool):
        if 0 <= suffix <= 32:
            return suffix
        raise ValueError(f"CIDR prefix must be between 0 and 32, got {suffix}.")

    text = str(suffix).strip().lstrip("/")
    if not text:
        raise ValueError("CIDR prefix or subnet mask cannot be empty.")

    if "." in text:
        return mask_str_to_prefix(text)

    if not text.isdigit():
        raise ValueError(
            f"Invalid prefix or subnet mask '{suffix}': use 0-32 or dotted mask like 255.255.255.0."
        )
    prefix = int(text)
    if not 0 <= prefix <= 32:
        raise ValueError(f"CIDR prefix /{prefix} is out of range (must be /0 through /32).")
    return prefix


def classify_ipv4_class(ip_int: int) -> str:
    """Return the traditional classful IPv4 designation based on the leading bits."""
    first_octet = (ip_int >> 24) & 0xFF
    if first_octet < 128:
        return "Class A"
    if first_octet < 192:
        return "Class B"
    if first_octet < 224:
        return "Class C"
    if first_octet < 240:
        return "Class D (Multicast)"
    return "Class E (Experimental)"


def classify_ipv4_scope(ip_int: int) -> str:
    """Return the IANA/RFC address scope for an IPv4 address."""
    for base_ip, prefix, label in _SPECIAL_RANGES:
        mask = prefix_to_mask_int(prefix)
        if (ip_int & mask) == (ipv4_to_int(base_ip) & mask):
            return label
    return "Public (Globally Routable)"


def calculate_subnet(target: str, mask_or_prefix: str | int | None = None) -> SubnetDetails:
    """Calculate comprehensive IPv4 subnet metrics from an IP/CIDR or IP + mask."""
    ip_int, prefix = parse_ip_and_prefix(target, mask_or_prefix)
    mask_int = prefix_to_mask_int(prefix)
    wildcard_int = (~mask_int) & UINT32_MAX
    network_int = ip_int & mask_int
    broadcast_int = network_int | wildcard_int

    host_bits = 32 - prefix
    total_addresses = 1 << host_bits

    special_note: str | None = None
    if prefix == 32:
        usable_hosts = 1
        first_usable_int = network_int
        last_usable_int = network_int
        usable_range = int_to_ipv4(network_int)
        special_note = "Host route (/32): targets a single IPv4 host or loopback interface."
        host_formula = "1 host (single /32 host route)"
    elif prefix == 31:
        usable_hosts = 2
        first_usable_int = network_int
        last_usable_int = broadcast_int
        usable_range = f"{int_to_ipv4(first_usable_int)} - {int_to_ipv4(last_usable_int)}"
        special_note = (
            "Point-to-point link (/31, RFC 3021): both addresses are usable hosts "
            "with no separate network/broadcast address overhead."
        )
        host_formula = "2^1 = 2 usable hosts (RFC 3021 point-to-point)"
    else:
        usable_hosts = total_addresses - 2
        first_usable_int = network_int + 1
        last_usable_int = broadcast_int - 1
        usable_range = f"{int_to_ipv4(first_usable_int)} - {int_to_ipv4(last_usable_int)}"
        host_formula = f"2^{host_bits} - 2 = {total_addresses:,} - 2 = {usable_hosts:,}"

    ip_str = int_to_ipv4(ip_int)
    mask_str = int_to_ipv4(mask_int)
    wildcard_str = int_to_ipv4(wildcard_int)
    network_str = int_to_ipv4(network_int)
    broadcast_str = int_to_ipv4(broadcast_int)

    binary = {
        "prefix": prefix,
        "ip_bits": f"{ip_int:032b}",
        "mask_bits": f"{mask_int:032b}",
        "wildcard_bits": f"{wildcard_int:032b}",
        "network_bits": f"{network_int:032b}",
        "broadcast_bits": f"{broadcast_int:032b}",
        "ip_dotted": int_to_binary_octets(ip_int),
        "mask_dotted": int_to_binary_octets(mask_int),
        "wildcard_dotted": int_to_binary_octets(wildcard_int),
        "network_dotted": int_to_binary_octets(network_int),
        "broadcast_dotted": int_to_binary_octets(broadcast_int),
    }

    math_steps = [
        {
            "step": "1. Bit Split",
            "formula": f"Network bits = {prefix}, Host bits = 32 - {prefix} = {host_bits}",
            "result": f"Mask {mask_str} (/{prefix})",
        },
        {
            "step": "2. Network Address (Bitwise AND)",
            "formula": f"{ip_str} AND {mask_str}",
            "result": network_str,
        },
        {
            "step": "3. Wildcard Mask (Bitwise NOT)",
            "formula": f"255.255.255.255 - {mask_str}",
            "result": wildcard_str,
        },
        {
            "step": "4. Broadcast Address (Bitwise OR)",
            "formula": f"{network_str} OR {wildcard_str}",
            "result": broadcast_str,
        },
        {
            "step": "5. Usable Host Capacity",
            "formula": host_formula,
            "result": usable_range,
        },
    ]

    return SubnetDetails(
        input_ip=ip_str,
        cidr=f"{network_str}/{prefix}",
        prefix=prefix,
        host_bits=host_bits,
        subnet_mask=mask_str,
        wildcard_mask=wildcard_str,
        network_address=network_str,
        broadcast_address=broadcast_str,
        first_usable=int_to_ipv4(first_usable_int),
        last_usable=int_to_ipv4(last_usable_int),
        usable_range=usable_range,
        total_addresses=total_addresses,
        usable_hosts=usable_hosts,
        ip_class=classify_ipv4_class(ip_int),
        scope=classify_ipv4_scope(ip_int),
        is_network_address=(ip_int == network_int),
        is_broadcast_address=(ip_int == broadcast_int),
        ip_integer=ip_int,
        network_integer=network_int,
        ip_hex=int_to_hex(ip_int),
        network_hex=int_to_hex(network_int),
        special_note=special_note,
        binary=binary,
        math_steps=math_steps,
    )


def check_ip_in_subnet(cidr: str, candidate_ip: str) -> dict[str, Any]:
    """Check whether a candidate IPv4 address lies within a given CIDR subnet."""
    subnet = calculate_subnet(cidr)
    candidate_int = ipv4_to_int(candidate_ip)
    mask_int = prefix_to_mask_int(subnet.prefix)
    candidate_network = candidate_int & mask_int
    belongs = candidate_network == subnet.network_integer

    role = "Outside subnet"
    if belongs:
        broadcast_int = ipv4_to_int(subnet.broadcast_address)
        if subnet.prefix == 32:
            role = "Host address (/32)"
        elif subnet.prefix == 31:
            role = "Point-to-point host address (RFC 3021)"
        elif candidate_int == subnet.network_integer:
            role = "Network identifier (reserved)"
        elif candidate_int == broadcast_int:
            role = "Broadcast address (reserved)"
        else:
            role = "Usable host address"

    return {
        "cidr": subnet.cidr,
        "candidate_ip": int_to_ipv4(candidate_int),
        "belongs": belongs,
        "role": role,
        "network_address": subnet.network_address,
        "broadcast_address": subnet.broadcast_address,
    }


def split_subnet(
    base_cidr: str,
    new_prefix: int | None = None,
    subnet_count: int | None = None,
    max_results: int = MAX_SPLIT_SUBNETS,
) -> dict[str, Any]:
    """Split a parent CIDR block into equal-size child subnets."""
    parent = calculate_subnet(base_cidr)

    if new_prefix is None and subnet_count is None:
        raise ValueError("Provide either 'new_prefix' or 'subnet_count' to split the subnet.")

    if new_prefix is not None:
        target_prefix = _parse_suffix(new_prefix)
    else:
        assert subnet_count is not None
        if not isinstance(subnet_count, int) or isinstance(subnet_count, bool) or subnet_count < 1:
            raise ValueError("Desired subnet count must be a positive integer.")
        borrowed_bits = math.ceil(math.log2(subnet_count))
        target_prefix = parent.prefix + borrowed_bits

    if target_prefix < parent.prefix:
        raise ValueError(
            f"Target prefix /{target_prefix} cannot be smaller than parent prefix /{parent.prefix}."
        )
    if target_prefix > 32:
        raise ValueError(
            f"Cannot split /{parent.prefix} into that many subnets (required prefix /{target_prefix} exceeds /32)."
        )

    borrowed_bits = target_prefix - parent.prefix
    total_subnets = 1 << borrowed_bits
    step = 1 << (32 - target_prefix)
    display_limit = max(1, min(max_results, MAX_SPLIT_SUBNETS))
    display_count = min(total_subnets, display_limit)

    subnets: list[dict[str, Any]] = []
    for index in range(display_count):
        net_int = parent.network_integer + (index * step)
        bcast_int = net_int + step - 1
        if target_prefix == 32:
            usable = 1
            first_u = net_int
            last_u = net_int
            usable_range = int_to_ipv4(net_int)
        elif target_prefix == 31:
            usable = 2
            first_u = net_int
            last_u = bcast_int
            usable_range = f"{int_to_ipv4(first_u)} - {int_to_ipv4(last_u)}"
        else:
            usable = step - 2
            first_u = net_int + 1
            last_u = bcast_int - 1
            usable_range = f"{int_to_ipv4(first_u)} - {int_to_ipv4(last_u)}"

        subnets.append(
            {
                "index": index + 1,
                "cidr": f"{int_to_ipv4(net_int)}/{target_prefix}",
                "network_address": int_to_ipv4(net_int),
                "broadcast_address": int_to_ipv4(bcast_int),
                "first_usable": int_to_ipv4(first_u),
                "last_usable": int_to_ipv4(last_u),
                "usable_range": usable_range,
                "usable_hosts": usable,
                "total_addresses": step,
            }
        )

    return {
        "parent_cidr": parent.cidr,
        "parent_prefix": parent.prefix,
        "new_prefix": target_prefix,
        "subnet_mask": int_to_ipv4(prefix_to_mask_int(target_prefix)),
        "wildcard_mask": int_to_ipv4((~prefix_to_mask_int(target_prefix)) & UINT32_MAX),
        "borrowed_bits": borrowed_bits,
        "total_subnets": total_subnets,
        "returned_subnets": len(subnets),
        "truncated": total_subnets > display_count,
        "addresses_per_subnet": step,
        "usable_hosts_per_subnet": subnets[0]["usable_hosts"] if subnets else 0,
        "subnets": subnets,
    }


def _summarize_range_to_cidrs(start_int: int, end_int: int) -> list[dict[str, Any]]:
    """Decompose an inclusive IPv4 integer range [start_int, end_int] into minimal CIDR blocks."""
    blocks: list[dict[str, Any]] = []
    cursor = start_int
    while cursor <= end_int:
        remaining = end_int - cursor + 1
        # Maximum power-of-two block size aligned with `cursor`.
        if cursor == 0:
            max_align = 1 << 32
        else:
            max_align = cursor & -cursor
        max_fit = 1 << (remaining.bit_length() - 1)
        block_size = min(max_align, max_fit)
        prefix = 32 - (block_size.bit_length() - 1)
        blocks.append(
            {
                "cidr": f"{int_to_ipv4(cursor)}/{prefix}",
                "network_address": int_to_ipv4(cursor),
                "broadcast_address": int_to_ipv4(cursor + block_size - 1),
                "total_addresses": block_size,
            }
        )
        cursor += block_size
    return blocks


def _minimal_prefix_for_hosts(required_hosts: int, allow_rfc3021: bool = False) -> int:
    """Return the longest (most specific) prefix that accommodates `required_hosts`."""
    if required_hosts < 1:
        raise ValueError("Required host count must be at least 1.")
    if allow_rfc3021:
        if required_hosts == 1:
            return 32
        if required_hosts == 2:
            return 31

    # Standard subnetting reserves network + broadcast addresses: 2^h - 2 >= required_hosts.
    total_needed = required_hosts + 2
    host_bits = max(2, math.ceil(math.log2(total_needed)))
    if host_bits > 32:
        raise ValueError(f"Host requirement ({required_hosts:,}) exceeds IPv4 address space.")
    return 32 - host_bits


def calculate_vlsm(
    base_cidr: str,
    requirements: list[dict[str, Any]],
    allow_rfc3021: bool = False,
) -> dict[str, Any]:
    """Compute Variable Length Subnet Masking (VLSM) allocations largest-first."""
    parent = calculate_subnet(base_cidr)
    if not requirements:
        raise ValueError("Add at least one subnet requirement (name and required host count).")
    if len(requirements) > 128:
        raise ValueError("VLSM planner supports up to 128 subnet entries per calculation.")

    normalized: list[tuple[int, str, int, int, int]] = []
    for idx, entry in enumerate(requirements):
        name = str(entry.get("name", "")).strip() or f"Subnet {idx + 1}"
        raw_hosts = entry.get("hosts")
        if isinstance(raw_hosts, bool):
            raise ValueError(f"Invalid host count for '{name}'.")
        try:
            hosts = int(raw_hosts)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Host count for '{name}' must be a positive integer.") from exc
        if hosts < 1:
            raise ValueError(f"Host count for '{name}' must be at least 1.")
        req_prefix = _minimal_prefix_for_hosts(hosts, allow_rfc3021=allow_rfc3021)
        block_size = 1 << (32 - req_prefix)
        normalized.append((idx, name, hosts, req_prefix, block_size))

    # Largest block size first (standard VLSM rule for alignment & zero fragmentation).
    normalized.sort(key=lambda item: (-item[4], -item[2], item[0]))

    total_required_space = sum(item[4] for item in normalized)
    if total_required_space > parent.total_addresses:
        raise ValueError(
            f"Address space exhausted: {parent.cidr} provides {parent.total_addresses:,} "
            f"total addresses, but the requested subnets require {total_required_space:,} addresses."
        )

    parent_end = parent.network_integer + parent.total_addresses - 1
    cursor = parent.network_integer
    allocations: list[dict[str, Any]] = []
    total_requested_hosts = 0
    total_usable_hosts = 0

    for _, name, hosts, req_prefix, block_size in normalized:
        # Align cursor to block_size boundary (guaranteed already aligned for largest-first).
        if cursor % block_size != 0:
            cursor = ((cursor // block_size) + 1) * block_size

        end_int = cursor + block_size - 1
        if end_int > parent_end:
            raise ValueError(
                f"Subnet '{name}' (/{req_prefix}) does not fit in remaining space of {parent.cidr}."
            )

        if req_prefix == 32:
            usable = 1
            first_u = cursor
            last_u = cursor
            usable_range = int_to_ipv4(cursor)
        elif req_prefix == 31:
            usable = 2
            first_u = cursor
            last_u = end_int
            usable_range = f"{int_to_ipv4(first_u)} - {int_to_ipv4(last_u)}"
        else:
            usable = block_size - 2
            first_u = cursor + 1
            last_u = end_int - 1
            usable_range = f"{int_to_ipv4(first_u)} - {int_to_ipv4(last_u)}"

        utilization_pct = round((hosts / usable) * 100, 1) if usable else 0.0
        total_requested_hosts += hosts
        total_usable_hosts += usable

        allocations.append(
            {
                "name": name,
                "required_hosts": hosts,
                "allocated_cidr": f"{int_to_ipv4(cursor)}/{req_prefix}",
                "prefix": req_prefix,
                "subnet_mask": int_to_ipv4(prefix_to_mask_int(req_prefix)),
                "wildcard_mask": int_to_ipv4((~prefix_to_mask_int(req_prefix)) & UINT32_MAX),
                "network_address": int_to_ipv4(cursor),
                "broadcast_address": int_to_ipv4(end_int),
                "first_usable": int_to_ipv4(first_u),
                "last_usable": int_to_ipv4(last_u),
                "usable_range": usable_range,
                "usable_hosts": usable,
                "total_addresses": block_size,
                "unused_hosts": usable - hosts,
                "utilization_pct": utilization_pct,
            }
        )
        cursor = end_int + 1

    remaining_addresses = (parent_end - cursor + 1) if cursor <= parent_end else 0
    free_blocks = _summarize_range_to_cidrs(cursor, parent_end) if remaining_addresses > 0 else []
    allocated_addresses = parent.total_addresses - remaining_addresses

    return {
        "base_cidr": parent.cidr,
        "allow_rfc3021": allow_rfc3021,
        "base_total_addresses": parent.total_addresses,
        "allocated_addresses": allocated_addresses,
        "remaining_addresses": remaining_addresses,
        "space_used_pct": round((allocated_addresses / parent.total_addresses) * 100, 1),
        "total_requested_hosts": total_requested_hosts,
        "total_usable_hosts": total_usable_hosts,
        "allocations": allocations,
        "free_blocks": free_blocks,
    }


def build_cidr_reference() -> list[dict[str, Any]]:
    """Build the complete /0 through /32 IPv4 CIDR quick-reference table."""
    rows: list[dict[str, Any]] = []
    for prefix in range(32, -1, -1):
        mask_int = prefix_to_mask_int(prefix)
        wildcard_int = (~mask_int) & UINT32_MAX
        total = 1 << (32 - prefix)
        if prefix == 32:
            usable = 1
        elif prefix == 31:
            usable = 2
        else:
            usable = total - 2

        rows.append(
            {
                "prefix": f"/{prefix}",
                "prefix_num": prefix,
                "subnet_mask": int_to_ipv4(mask_int),
                "wildcard_mask": int_to_ipv4(wildcard_int),
                "host_bits": 32 - prefix,
                "total_addresses": total,
                "usable_hosts": usable,
                "use_case": _PREFIX_USE_CASES.get(prefix, ""),
            }
        )
    return rows
